import {
  AES_256_KEY_LENGTH,
  AES_GCM_AUTH_TAG_LENGTH,
  AES_GCM_NONCE_LENGTH,
  computeSha256Hex,
  constantTimeSha256HexEqual,
  decryptAes256Gcm,
  decryptCascadeAesChaCha,
  encryptAes256Gcm,
  encryptCascadeAesChaCha,
  generateNonce,
} from './cipher.js';
import { KilitDocError } from './errors.js';
import {
  ARGON2ID_PROFILES,
  ARGON2ID_SALT_LENGTH,
  DEFAULT_ARGON2ID_PARAMS,
  combinePasswordWithKeyfile,
  deriveKeyArgon2id,
  generateSalt,
  resolveSecurityProfileFromParams,
  validateArgon2idParams,
  type Argon2idParams,
  type SecurityProfile,
} from './kdf.js';
import {
  CONTAINER_SEAL_MAC_LENGTH,
  KEY_COMMITMENT_LENGTH,
  computeContainerSealMac,
  computeKeyCommitment,
  verifyContainerSealMac,
  verifyKeyCommitment,
} from './keyCommitment.js';
import { zeroize } from './memory.js';
import {
  computePadmePaddedLength,
  padPayloadBytes,
  unpadPayloadBytes,
} from './padding.js';
import {
  decryptStreamChunks,
  encryptStreamChunks,
  type StreamCipherMode,
} from './streamCipher.js';

export const KDOC_MAGIC_ASCII = 'KDOC' as const;
export const KDOC_MAGIC_BYTES: Readonly<Buffer> = Buffer.from([
  0x4b, 0x44, 0x4f, 0x43,
]);
export const KDOC_HEADER_SIZE = 54;
export const KDOC_VERSION_1 = 0x0001;
export const KDOC_VERSION_2 = 0x0002;
export const KDOC_VERSION_3 = 0x0003;
export const KDOC_DEFAULT_FLAGS = 0x0000;
export const KDOC_FLAG_KEYFILE = 0x0001;
export const KDOC_FLAG_PADDED = 0x0002;
export const KDOC_FLAG_COMMITTED = 0x0004;
export const KDOC_FLAG_STREAMING = 0x0008;
export const KDOC_KDF_ARGON2ID = 0x01;
export const KDOC_CIPHER_AES_256_GCM = 0x01;
export const KDOC_CIPHER_CASCADE_AES_CHACHA = 0x02;
export const KDOC_CIPHER_XCHACHA20_POLY1305 = 0x03;
export const KDOC_CIPHER_CASCADE_AES_XCHACHA = 0x04;
export const KDOC_MIN_CONTAINER_SIZE =
  KDOC_HEADER_SIZE + AES_GCM_AUTH_TAG_LENGTH;
export const KDOC_MAX_METADATA_BYTES = 64 * 1024; // 64 KiB üst sınır

export type KdocCipherMode =
  | 'aes-256-gcm'
  | 'cascade-aes-chacha'
  | 'xchacha20-poly1305'
  | 'cascade-aes-xchacha';

const HEX_64_REGEX = /^[0-9a-fA-F]{64}$/;

export interface KdocHeader {
  readonly version: number;
  readonly flags: number;
  readonly kdfId: number;
  readonly cipherId: number;
  readonly kdfMemoryKiB: number;
  readonly kdfIterations: number;
  readonly kdfParallelism: number;
  readonly salt: Buffer;
  readonly nonce: Buffer;
  readonly ciphertextLength: bigint;
}

export interface KdocDocumentMetadataInput {
  readonly originalName: string;
  readonly extension?: string;
  readonly ext?: string;
  readonly mimeType: string;
  readonly createdAt?: string;
}

export interface KdocDocumentMetadata {
  readonly originalName: string;
  readonly extension: string;
  readonly ext: string;
  readonly mimeType: string;
  readonly size: number;
  readonly sha256: string;
  readonly createdAt: string;
}

export interface SealKdocOptions {
  readonly flags?: number;
  readonly kdf?: Partial<Argon2idParams>;
  readonly kdfParams?: Partial<Argon2idParams>;
  readonly securityProfile?: SecurityProfile;
  readonly cipherMode?: KdocCipherMode;
  readonly enablePadding?: boolean;
  readonly useStreamingV3?: boolean;
  readonly keyfileBytes?: Buffer | Uint8Array;
}

export interface OpenKdocOptions {
  readonly keyfileBytes?: Buffer | Uint8Array;
}

export interface KdocContainerInspection {
  readonly version: number;
  readonly cipherMode: KdocCipherMode;
  readonly securityProfile: SecurityProfile | 'custom';
  readonly memoryKiB: number;
  readonly iterations: number;
  readonly parallelism: number;
  readonly requiresKeyfile: boolean;
  readonly isPadded: boolean;
  readonly totalSize: number;
}

export interface SealedKdocResult {
  readonly container: Buffer;
  readonly header: KdocHeader;
  readonly metadata: KdocDocumentMetadata;
}

export interface OpenedKdocResult {
  readonly header: KdocHeader;
  readonly metadata: KdocDocumentMetadata;
  readonly plaintext: Buffer;
}

function asBufferView(bytes: Buffer | Uint8Array): Buffer {
  if (Buffer.isBuffer(bytes)) {
    return bytes;
  }
  return Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength);
}

function hasValidMagic(view: Buffer): boolean {
  return (
    view.byteLength >= 4 &&
    view[0] === KDOC_MAGIC_BYTES[0] &&
    view[1] === KDOC_MAGIC_BYTES[1] &&
    view[2] === KDOC_MAGIC_BYTES[2] &&
    view[3] === KDOC_MAGIC_BYTES[3]
  );
}

function validateHeaderVersionAndAlgorithms(
  version: number,
  flags: number,
  kdfId: number,
  cipherId: number,
): void {
  if (
    version !== KDOC_VERSION_1 &&
    version !== KDOC_VERSION_2 &&
    version !== KDOC_VERSION_3
  ) {
    throw new KilitDocError(
      'UNSUPPORTED_VERSION',
      'Desteklenmeyen .kdoc kapsayıcı sürümü.',
    );
  }

  if (kdfId !== KDOC_KDF_ARGON2ID) {
    throw new KilitDocError(
      'UNSUPPORTED_ALGORITHM',
      'Desteklenmeyen KDF algoritması kimliği.',
    );
  }

  if (version === KDOC_VERSION_1) {
    if (cipherId !== KDOC_CIPHER_AES_256_GCM) {
      throw new KilitDocError(
        'UNSUPPORTED_ALGORITHM',
        'Kapsayıcıdaki şifreleme algoritması v1 sürümünde desteklenmiyor.',
      );
    }
    return;
  }

  if (version === KDOC_VERSION_2) {
    if (
      cipherId !== KDOC_CIPHER_AES_256_GCM &&
      cipherId !== KDOC_CIPHER_CASCADE_AES_CHACHA
    ) {
      throw new KilitDocError(
        'UNSUPPORTED_ALGORITHM',
        'Kapsayıcıdaki şifreleme algoritması desteklenmiyor.',
      );
    }

    const allowedV2Flags = KDOC_FLAG_KEYFILE | KDOC_FLAG_PADDED;
    if ((flags & ~allowedV2Flags) !== 0) {
      throw new KilitDocError(
        'CORRUPTED_CONTAINER',
        'Kapsayıcı v2 başlığında tanınmayan veya rezerve bayrak bitleri bulundu.',
      );
    }

    const hasV2Feature =
      cipherId === KDOC_CIPHER_CASCADE_AES_CHACHA ||
      (flags & allowedV2Flags) !== 0;

    if (!hasV2Feature) {
      throw new KilitDocError(
        'UNSUPPORTED_VERSION',
        'Bu .kdoc sürüm başlığı geçersiz veya desteklenmeyen v2 yapılandırması içeriyor.',
      );
    }
    return;
  }

  // v3: CMT-4 Key-Commitment + 64 KiB STREAM parçalı şifreleme + XChaCha20-Poly1305 / Cascade
  if (
    cipherId !== KDOC_CIPHER_AES_256_GCM &&
    cipherId !== KDOC_CIPHER_XCHACHA20_POLY1305 &&
    cipherId !== KDOC_CIPHER_CASCADE_AES_XCHACHA
  ) {
    throw new KilitDocError(
      'UNSUPPORTED_ALGORITHM',
      'Kapsayıcıdaki şifreleme algoritması v3 sürümünde desteklenmiyor.',
    );
  }

  const allowedV3Flags =
    KDOC_FLAG_KEYFILE |
    KDOC_FLAG_PADDED |
    KDOC_FLAG_COMMITTED |
    KDOC_FLAG_STREAMING;
  if ((flags & ~allowedV3Flags) !== 0) {
    throw new KilitDocError(
      'CORRUPTED_CONTAINER',
      'Kapsayıcı v3 başlığında tanınmayan veya rezerve bayrak bitleri bulundu.',
    );
  }
  if (
    (flags & KDOC_FLAG_COMMITTED) === 0 ||
    (flags & KDOC_FLAG_STREAMING) === 0
  ) {
    throw new KilitDocError(
      'CORRUPTED_CONTAINER',
      'Kapsayıcı v3 başlığı zorunlu CMT-4 ve STREAM bayraklarını içermiyor.',
    );
  }
}

/**
 * PROJE_MAKALESI.md Bölüm 3.4 ile bayt bazında %100 uyumlu 54 baytlık Big-Endian
 * `.kdoc` (v1 ve v2) sabit başlığını kodlar. Bu 54 bayt aynı zamanda AEAD AAD girdisidir.
 */
export function encodeKdocHeader(header: KdocHeader): Buffer {
  if (
    !Number.isInteger(header.flags) ||
    header.flags < 0 ||
    header.flags > 0xffff
  ) {
    throw new KilitDocError(
      'INVALID_FORMAT',
      'Kapsayıcı bayrak alanı 16-bit işaretsiz tamsayı olmalıdır.',
    );
  }

  validateHeaderVersionAndAlgorithms(
    header.version,
    header.flags,
    header.kdfId,
    header.cipherId,
  );

  validateArgon2idParams(
    {
      memoryKiB: header.kdfMemoryKiB,
      iterations: header.kdfIterations,
      parallelism: header.kdfParallelism,
      dkLen: AES_256_KEY_LENGTH,
    },
    'CORRUPTED_CONTAINER',
  );

  if (header.salt.byteLength !== ARGON2ID_SALT_LENGTH) {
    throw new KilitDocError(
      'INVALID_FORMAT',
      `Başlık salt alanı tam olarak ${ARGON2ID_SALT_LENGTH} bayt olmalıdır.`,
    );
  }
  if (header.nonce.byteLength !== AES_GCM_NONCE_LENGTH) {
    throw new KilitDocError(
      'INVALID_FORMAT',
      `Başlık nonce alanı tam olarak ${AES_GCM_NONCE_LENGTH} bayt olmalıdır.`,
    );
  }
  const minCiphertextLength =
    header.version === KDOC_VERSION_3
      ? BigInt(KEY_COMMITMENT_LENGTH + 21)
      : header.cipherId === KDOC_CIPHER_CASCADE_AES_CHACHA
        ? BigInt(AES_GCM_AUTH_TAG_LENGTH)
        : 1n;
  if (
    header.ciphertextLength < minCiphertextLength ||
    header.ciphertextLength > BigInt(Number.MAX_SAFE_INTEGER)
  ) {
    throw new KilitDocError(
      'INVALID_FORMAT',
      'Başlık şifreli yük uzunluğu geçersiz.',
    );
  }

  const out = Buffer.alloc(KDOC_HEADER_SIZE);
  // [0..3] Magic Bytes: "KDOC"
  out.set(KDOC_MAGIC_BYTES, 0);
  // [4..5] Format Version (UInt16BE)
  out.writeUInt16BE(header.version, 4);
  // [6..7] Flags (UInt16BE)
  out.writeUInt16BE(header.flags, 6);
  // [8] KDF Algorithm ID (UInt8)
  out.writeUInt8(header.kdfId, 8);
  // [9] Cipher Algorithm ID (UInt8)
  out.writeUInt8(header.cipherId, 9);
  // [10..13] KDF Memory m in KiB (UInt32BE)
  out.writeUInt32BE(header.kdfMemoryKiB, 10);
  // [14..15] KDF Iterations t (UInt16BE)
  out.writeUInt16BE(header.kdfIterations, 14);
  // [16..17] KDF Parallelism p (UInt16BE)
  out.writeUInt16BE(header.kdfParallelism, 16);
  // [18..33] Salt (16B)
  out.set(header.salt, 18);
  // [34..45] Nonce / IV (12B)
  out.set(header.nonce, 34);
  // [46..53] Ciphertext Length N (BigUInt64BE)
  out.writeBigUInt64BE(header.ciphertextLength, 46);

  return out;
}

/**
 * 54 baytlık Big-Endian `.kdoc` başlığını ayrıştırır; sihirli baytları, sürümü,
 * algoritma kimliklerini ve DoS korumalı KDF parametre sınırlarını doğrular.
 */
export function parseKdocHeader(kdocBytes: Buffer | Uint8Array): KdocHeader {
  const view = asBufferView(kdocBytes);

  if (view.byteLength >= 4 && !hasValidMagic(view)) {
    throw new KilitDocError(
      'INVALID_FORMAT',
      'Geçersiz dosya formatı: KDOC başlık imzası bulunamadı.',
    );
  }

  if (view.byteLength < KDOC_HEADER_SIZE) {
    throw new KilitDocError(
      'CORRUPTED_CONTAINER',
      'Kapsayıcı başlığı kesik veya eksik.',
    );
  }

  const version = view.readUInt16BE(4);
  const flags = view.readUInt16BE(6);
  const kdfId = view.readUInt8(8);
  const cipherId = view.readUInt8(9);

  validateHeaderVersionAndAlgorithms(version, flags, kdfId, cipherId);

  const kdfMemoryKiB = view.readUInt32BE(10);
  const kdfIterations = view.readUInt16BE(14);
  const kdfParallelism = view.readUInt16BE(16);

  // KDF DoS koruması: aşırı bellek/iterasyon isteyen sahte başlıkları KDF çalışmadan reddet
  validateArgon2idParams(
    {
      memoryKiB: kdfMemoryKiB,
      iterations: kdfIterations,
      parallelism: kdfParallelism,
      dkLen: AES_256_KEY_LENGTH,
    },
    'CORRUPTED_CONTAINER',
  );

  const salt = Buffer.from(view.subarray(18, 34));
  const nonce = Buffer.from(view.subarray(34, 46));
  const ciphertextLength = view.readBigUInt64BE(46);

  const minCiphertextLength =
    version === KDOC_VERSION_3
      ? BigInt(KEY_COMMITMENT_LENGTH + 21)
      : cipherId === KDOC_CIPHER_CASCADE_AES_CHACHA
        ? BigInt(AES_GCM_AUTH_TAG_LENGTH)
        : 1n;

  if (
    ciphertextLength < minCiphertextLength ||
    ciphertextLength > BigInt(Number.MAX_SAFE_INTEGER)
  ) {
    throw new KilitDocError(
      'CORRUPTED_CONTAINER',
      'Kapsayıcı başlığındaki şifreli yük uzunluğu geçersiz.',
    );
  }

  return {
    version,
    flags,
    kdfId,
    cipherId,
    kdfMemoryKiB,
    kdfIterations,
    kdfParallelism,
    salt,
    nonce,
    ciphertextLength,
  };
}

function packInnerPayload(
  plaintextBytes: Buffer | Uint8Array,
  metadataInput: KdocDocumentMetadataInput,
): { readonly innerPayload: Buffer; readonly metadata: KdocDocumentMetadata } {
  const originalName = metadataInput.originalName;
  if (
    typeof originalName !== 'string' ||
    originalName.trim().length === 0 ||
    originalName.includes('\0') ||
    originalName.length > 1024
  ) {
    throw new KilitDocError(
      'INVALID_FORMAT',
      'Üst veri dosya adı geçersiz karakter içeriyor veya çok uzun.',
    );
  }

  const normalizedExt = metadataInput.extension ?? metadataInput.ext ?? '';
  const mimeType =
    typeof metadataInput.mimeType === 'string' &&
    metadataInput.mimeType.trim().length > 0
      ? metadataInput.mimeType
      : 'application/octet-stream';
  const createdAt = metadataInput.createdAt ?? new Date().toISOString();

  const metadata: KdocDocumentMetadata = {
    originalName,
    extension: normalizedExt,
    ext: normalizedExt,
    mimeType,
    size: plaintextBytes.byteLength,
    sha256: computeSha256Hex(plaintextBytes),
    createdAt,
  };

  const metadataJson = JSON.stringify(metadata);
  const metadataBytes = Buffer.from(metadataJson, 'utf8');

  try {
    if (metadataBytes.byteLength > KDOC_MAX_METADATA_BYTES) {
      throw new KilitDocError(
        'INVALID_FORMAT',
        'Belge üst verisi izin verilen maksimum boyutu aşıyor.',
      );
    }

    const innerPayload = Buffer.alloc(
      4 + metadataBytes.byteLength + plaintextBytes.byteLength,
    );
    innerPayload.writeUInt32BE(metadataBytes.byteLength, 0);
    innerPayload.set(metadataBytes, 4);
    innerPayload.set(plaintextBytes, 4 + metadataBytes.byteLength);

    return { innerPayload, metadata };
  } finally {
    zeroize(metadataBytes);
  }
}

function unpackAndVerifyInnerPayload(
  innerPayload: Buffer,
  isPadded: boolean,
): {
  readonly metadata: KdocDocumentMetadata;
  readonly plaintext: Buffer;
} {
  if (innerPayload.byteLength < 6) {
    throw new KilitDocError(
      'CORRUPTED_CONTAINER',
      'Çözülen iç yük geçerli üst veri yapısına sahip değil.',
    );
  }

  const metadataLength = innerPayload.readUInt32BE(0);
  if (
    metadataLength < 2 ||
    metadataLength > KDOC_MAX_METADATA_BYTES ||
    4 + metadataLength > innerPayload.byteLength
  ) {
    throw new KilitDocError(
      'CORRUPTED_CONTAINER',
      'Çözülen iç yükteki üst veri uzunluğu geçersiz.',
    );
  }

  let parsed: unknown;
  try {
    const metadataJson = new TextDecoder('utf-8', { fatal: true }).decode(
      innerPayload.subarray(4, 4 + metadataLength),
    );
    parsed = JSON.parse(metadataJson) as unknown;
  } catch {
    throw new KilitDocError(
      'CORRUPTED_CONTAINER',
      'Çözülen üst veri JSON biçiminde ayrıştırılamadı.',
    );
  }

  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
    throw new KilitDocError(
      'CORRUPTED_CONTAINER',
      'Çözülen üst veri nesnesi geçersiz.',
    );
  }

  const record = parsed as Record<string, unknown>;
  const getOwn = (key: string): unknown =>
    Object.hasOwn(record, key) ? record[key] : undefined;
  const originalName = getOwn('originalName');
  const rawExtension = getOwn('extension');
  const rawExt = getOwn('ext');
  const mimeType = getOwn('mimeType');
  const size = getOwn('size');
  const sha256 = getOwn('sha256');
  const rawCreatedAt = getOwn('createdAt');

  if (
    typeof originalName !== 'string' ||
    originalName.trim().length === 0 ||
    typeof mimeType !== 'string' ||
    typeof size !== 'number' ||
    !Number.isSafeInteger(size) ||
    size < 0 ||
    typeof sha256 !== 'string' ||
    !HEX_64_REGEX.test(sha256)
  ) {
    throw new KilitDocError(
      'CORRUPTED_CONTAINER',
      'Çözülen belge üst verisi eksik veya bozuk alanlar içeriyor.',
    );
  }

  const resolvedExt =
    typeof rawExtension === 'string'
      ? rawExtension
      : typeof rawExt === 'string'
        ? rawExt
        : '';
  const createdAt = typeof rawCreatedAt === 'string' ? rawCreatedAt : '';

  const documentSlice = innerPayload.subarray(4 + metadataLength);
  let plaintext: Buffer;

  if (isPadded) {
    const expectedPaddedTotal = computePadmePaddedLength(
      4 + metadataLength + size,
    );
    if (
      innerPayload.byteLength !== expectedPaddedTotal ||
      documentSlice.byteLength < size
    ) {
      throw new KilitDocError(
        'INTEGRITY_MISMATCH',
        'PADME dolgulu iç yük boyutu beklenen kriptografik basamakla eşleşmiyor.',
      );
    }
    plaintext = unpadPayloadBytes(documentSlice, size);
  } else {
    if (documentSlice.byteLength !== size) {
      throw new KilitDocError(
        'INTEGRITY_MISMATCH',
        'Çözülen belge boyutu üst verideki boyutla eşleşmiyor.',
      );
    }
    plaintext = Buffer.from(documentSlice);
  }

  const actualSha256Hex = computeSha256Hex(plaintext);
  if (!constantTimeSha256HexEqual(actualSha256Hex, sha256)) {
    zeroize(plaintext);
    throw new KilitDocError(
      'INTEGRITY_MISMATCH',
      'Çözülen belgenin SHA-256 bütünlük özeti doğrulamadan geçemedi.',
    );
  }

  const metadata: KdocDocumentMetadata = {
    originalName,
    extension: resolvedExt,
    ext: resolvedExt,
    mimeType,
    size,
    sha256: sha256.toLowerCase(),
    createdAt,
  };

  return {
    metadata,
    plaintext,
  };
}

function resolveEffectiveKdfParams(options: SealKdocOptions): Argon2idParams {
  let baseParams: Readonly<Argon2idParams> = DEFAULT_ARGON2ID_PARAMS;

  if (options.securityProfile !== undefined) {
    if (!Object.hasOwn(ARGON2ID_PROFILES, options.securityProfile)) {
      throw new KilitDocError(
        'INVALID_KDF_PARAMS',
        'Geçersiz Argon2id güvenlik profili belirtildi.',
      );
    }
    baseParams = ARGON2ID_PROFILES[options.securityProfile];
  }

  const override = options.kdfParams ?? options.kdf;
  const effective: Argon2idParams = {
    memoryKiB:
      override?.memoryKiB ?? options.kdf?.memoryKiB ?? baseParams.memoryKiB,
    iterations:
      override?.iterations ?? options.kdf?.iterations ?? baseParams.iterations,
    parallelism:
      override?.parallelism ??
      options.kdf?.parallelism ??
      baseParams.parallelism,
    dkLen: AES_256_KEY_LENGTH,
  };

  validateArgon2idParams(effective, 'INVALID_KDF_PARAMS');
  return effective;
}

/**
 * Bir belgeyi üst verileriyle birlikte Argon2id + (AES-256-GCM veya Çift Kaskad
 * AES-256-GCM + ChaCha20-Poly1305) kullanarak 54 baytlık AAD korumalı ikili `.kdoc`
 * (v1 veya v2) kapsayıcısına mühürler.
 */
export async function sealKdoc(
  plaintextBytes: Buffer | Uint8Array,
  metadataInput: KdocDocumentMetadataInput,
  keyBuf: Buffer | Uint8Array,
  options: SealKdocOptions = {},
): Promise<SealedKdocResult> {
  if (keyBuf.byteLength === 0) {
    throw new KilitDocError(
      'INVALID_KEY_POLICY',
      'Mühürleme için boş erişim anahtarı kullanılamaz.',
    );
  }

  const cipherMode: KdocCipherMode = options.cipherMode ?? 'aes-256-gcm';
  if (
    cipherMode !== 'aes-256-gcm' &&
    cipherMode !== 'cascade-aes-chacha' &&
    cipherMode !== 'xchacha20-poly1305' &&
    cipherMode !== 'cascade-aes-xchacha'
  ) {
    throw new KilitDocError(
      'UNSUPPORTED_ALGORITHM',
      'Desteklenmeyen şifreleme modu belirtildi.',
    );
  }

  const enablePadding = options.enablePadding === true;
  const hasKeyfile = options.keyfileBytes !== undefined;
  if (hasKeyfile && options.keyfileBytes.byteLength === 0) {
    throw new KilitDocError(
      'INVALID_KDF_PARAMS',
      'İkinci faktör anahtar dosyası (Keyfile) boş olamaz.',
    );
  }

  const kdfParams = resolveEffectiveKdfParams(options);

  const useV3 =
    options.useStreamingV3 === true ||
    cipherMode === 'xchacha20-poly1305' ||
    cipherMode === 'cascade-aes-xchacha';
  const useV2 =
    !useV3 &&
    (cipherMode === 'cascade-aes-chacha' || enablePadding || hasKeyfile);
  const version = useV3
    ? KDOC_VERSION_3
    : useV2
      ? KDOC_VERSION_2
      : KDOC_VERSION_1;
  const cipherId = useV3
    ? cipherMode === 'cascade-aes-xchacha' || cipherMode === 'cascade-aes-chacha'
      ? KDOC_CIPHER_CASCADE_AES_XCHACHA
      : cipherMode === 'xchacha20-poly1305'
        ? KDOC_CIPHER_XCHACHA20_POLY1305
        : KDOC_CIPHER_AES_256_GCM
    : cipherMode === 'cascade-aes-chacha'
      ? KDOC_CIPHER_CASCADE_AES_CHACHA
      : KDOC_CIPHER_AES_256_GCM;

  let flags = options.flags ?? KDOC_DEFAULT_FLAGS;
  if (useV3) {
    flags |= KDOC_FLAG_COMMITTED | KDOC_FLAG_STREAMING;
    if (hasKeyfile) {
      flags |= KDOC_FLAG_KEYFILE;
    }
    if (enablePadding) {
      flags |= KDOC_FLAG_PADDED;
    }
  } else if (useV2) {
    if (hasKeyfile) {
      flags |= KDOC_FLAG_KEYFILE;
    }
    if (enablePadding) {
      flags |= KDOC_FLAG_PADDED;
    }
  }

  const { innerPayload: rawInnerPayload, metadata } = packInnerPayload(
    plaintextBytes,
    metadataInput,
  );

  let effectiveInnerPayload: Buffer = rawInnerPayload;
  let paddedInnerPayload: Buffer | null = null;
  let combinedPasswordBuf: Buffer | null = null;
  let derivedKey: Buffer | null = null;
  let keyCommitment: Buffer | null = null;
  let streamFrames: Buffer | null = null;
  let v3Body: Buffer | null = null;
  let sealMac: Buffer | null = null;

  try {
    if (enablePadding) {
      paddedInnerPayload = padPayloadBytes(rawInnerPayload);
      effectiveInnerPayload = paddedInnerPayload;
    }

    const salt = generateSalt();
    const nonce = generateNonce();

    const kdfPasswordInput: Buffer | Uint8Array =
      hasKeyfile && options.keyfileBytes !== undefined
        ? (combinedPasswordBuf = combinePasswordWithKeyfile(
            keyBuf,
            options.keyfileBytes,
          ))
        : keyBuf;

    if (useV3) {
      // V3 gövde uzunluğunu önce STREAM + CMT-4 ile hesaplayıp başlık AAD'sini kilitle
      const streamMode: StreamCipherMode =
        cipherId === KDOC_CIPHER_CASCADE_AES_XCHACHA
          ? 'cascade-aes-xchacha'
          : cipherId === KDOC_CIPHER_XCHACHA20_POLY1305
            ? 'xchacha20-poly1305'
            : 'aes-256-gcm';

      // Her STREAM parçasının kesin şifreli boyutunu önceden hesapla
      const chunkCount =
        effectiveInnerPayload.byteLength === 0
          ? 1
          : Math.ceil(effectiveInnerPayload.byteLength / (64 * 1024));
      const perChunkOverhead =
        5 +
        (streamMode === 'cascade-aes-xchacha' ? AES_GCM_AUTH_TAG_LENGTH : 0) +
        AES_GCM_AUTH_TAG_LENGTH;
      const expectedStreamLen =
        effectiveInnerPayload.byteLength + chunkCount * perChunkOverhead;
      const expectedBodyLen = KEY_COMMITMENT_LENGTH + expectedStreamLen;

      const header: KdocHeader = {
        version,
        flags,
        kdfId: KDOC_KDF_ARGON2ID,
        cipherId,
        kdfMemoryKiB: kdfParams.memoryKiB,
        kdfIterations: kdfParams.iterations,
        kdfParallelism: kdfParams.parallelism,
        salt,
        nonce,
        ciphertextLength: BigInt(expectedBodyLen),
      };

      const headerBuf = encodeKdocHeader(header);
      derivedKey = await deriveKeyArgon2id(kdfPasswordInput, salt, kdfParams);
      keyCommitment = computeKeyCommitment(derivedKey, salt, nonce, headerBuf);
      streamFrames = encryptStreamChunks(
        effectiveInnerPayload,
        derivedKey,
        salt,
        nonce,
        headerBuf,
        keyCommitment,
        streamMode,
      );

      if (streamFrames.byteLength !== expectedStreamLen) {
        throw new KilitDocError(
          'CORRUPTED_CONTAINER',
          'STREAM şifreli yük uzunluğu başlık uzunluğu ile tutarsız.',
        );
      }

      v3Body = Buffer.alloc(KEY_COMMITMENT_LENGTH + streamFrames.byteLength);
      v3Body.set(keyCommitment, 0);
      v3Body.set(streamFrames, KEY_COMMITMENT_LENGTH);

      sealMac = computeContainerSealMac(derivedKey, salt, headerBuf, v3Body);

      const container = Buffer.alloc(
        KDOC_HEADER_SIZE + v3Body.byteLength + CONTAINER_SEAL_MAC_LENGTH,
      );
      container.set(headerBuf, 0);
      container.set(v3Body, KDOC_HEADER_SIZE);
      container.set(sealMac, KDOC_HEADER_SIZE + v3Body.byteLength);

      return {
        container,
        header,
        metadata,
      };
    }

    const expectedCiphertextLength =
      cipherId === KDOC_CIPHER_CASCADE_AES_CHACHA
        ? effectiveInnerPayload.byteLength + AES_GCM_AUTH_TAG_LENGTH
        : effectiveInnerPayload.byteLength;

    const header: KdocHeader = {
      version,
      flags,
      kdfId: KDOC_KDF_ARGON2ID,
      cipherId,
      kdfMemoryKiB: kdfParams.memoryKiB,
      kdfIterations: kdfParams.iterations,
      kdfParallelism: kdfParams.parallelism,
      salt,
      nonce,
      ciphertextLength: BigInt(expectedCiphertextLength),
    };

    const headerBuf = encodeKdocHeader(header);

    derivedKey = await deriveKeyArgon2id(kdfPasswordInput, salt, kdfParams);

    const { ciphertext, authTag } =
      cipherId === KDOC_CIPHER_CASCADE_AES_CHACHA
        ? encryptCascadeAesChaCha(
            effectiveInnerPayload,
            derivedKey,
            salt,
            nonce,
            headerBuf,
          )
        : encryptAes256Gcm(derivedKey, effectiveInnerPayload, headerBuf, nonce);

    if (ciphertext.byteLength !== expectedCiphertextLength) {
      throw new KilitDocError(
        'CORRUPTED_CONTAINER',
        'Şifreli yük uzunluğu başlık uzunluğu ile tutarsız.',
      );
    }

    const container = Buffer.alloc(
      KDOC_HEADER_SIZE + ciphertext.byteLength + AES_GCM_AUTH_TAG_LENGTH,
    );
    container.set(headerBuf, 0);
    container.set(ciphertext, KDOC_HEADER_SIZE);
    container.set(authTag, KDOC_HEADER_SIZE + ciphertext.byteLength);

    return {
      container,
      header,
      metadata,
    };
  } finally {
    zeroize(
      combinedPasswordBuf,
      derivedKey,
      rawInnerPayload,
      paddedInnerPayload,
      keyCommitment,
      streamFrames,
      v3Body,
      sealMac,
    );
  }
}

/**
 * İkili `.kdoc` (v1 ve v2) kapsayıcısını doğrular, 54 baytlık AAD başlığı + AEAD Auth Tag
 * (tek katman AES-256-GCM veya çift katman ChaCha20-Poly1305 + AES-256-GCM) doğrulamasını uygular,
 * gerekirse PADME dolgusunu kaldırır, iç SHA-256 özetini sabit zamanlı kontrol eder ve orijinal
 * belgeyi üst verileriyle birlikte döndürür.
 */
export async function openKdoc(
  kdocBytes: Buffer | Uint8Array,
  keyBuf: Buffer | Uint8Array,
  options: OpenKdocOptions = {},
): Promise<OpenedKdocResult> {
  const view = asBufferView(kdocBytes);
  const header = parseKdocHeader(view);

  const expectedTotalSize =
    BigInt(KDOC_HEADER_SIZE) +
    header.ciphertextLength +
    BigInt(AES_GCM_AUTH_TAG_LENGTH);

  if (BigInt(view.byteLength) !== expectedTotalSize) {
    throw new KilitDocError(
      'CORRUPTED_CONTAINER',
      'Kapsayıcı boyutu başlık bilgisiyle eşleşmiyor; dosya kesik veya bozulmuş.',
    );
  }

  const requiresKeyfile =
    (header.version === KDOC_VERSION_2 || header.version === KDOC_VERSION_3) &&
    (header.flags & KDOC_FLAG_KEYFILE) !== 0;

  if (
    requiresKeyfile &&
    (options.keyfileBytes === undefined ||
      options.keyfileBytes.byteLength === 0)
  ) {
    throw new KilitDocError(
      'KEYFILE_REQUIRED',
      'Bu kapsayıcı 2. faktör anahtar dosyası (Keyfile) gerektiriyor.',
    );
  }

  if (keyBuf.byteLength === 0) {
    throw new KilitDocError(
      'AUTH_FAILED',
      'Kimlik doğrulama başarısız: anahtar boş olamaz.',
    );
  }

  const ciphertextLength = Number(header.ciphertextLength);
  const aad = view.subarray(0, KDOC_HEADER_SIZE);
  const ciphertext = view.subarray(
    KDOC_HEADER_SIZE,
    KDOC_HEADER_SIZE + ciphertextLength,
  );
  const authTag = view.subarray(
    KDOC_HEADER_SIZE + ciphertextLength,
    KDOC_HEADER_SIZE + ciphertextLength + AES_GCM_AUTH_TAG_LENGTH,
  );

  let combinedPasswordBuf: Buffer | null = null;
  let derivedKey: Buffer | null = null;
  let innerPayload: Buffer | null = null;

  try {
    const kdfPasswordInput: Buffer | Uint8Array =
      requiresKeyfile && options.keyfileBytes !== undefined
        ? (combinedPasswordBuf = combinePasswordWithKeyfile(
            keyBuf,
            options.keyfileBytes,
          ))
        : keyBuf;

    derivedKey = await deriveKeyArgon2id(kdfPasswordInput, header.salt, {
      memoryKiB: header.kdfMemoryKiB,
      iterations: header.kdfIterations,
      parallelism: header.kdfParallelism,
      dkLen: AES_256_KEY_LENGTH,
    });

    if (header.version === KDOC_VERSION_3) {
      if (
        !verifyContainerSealMac(authTag, derivedKey, header.salt, aad, ciphertext)
      ) {
        throw new KilitDocError(
          'AUTH_FAILED',
          'Kimlik doğrulama başarısız: anahtar hatalı veya kapsayıcı bütünlüğü bozulmuş.',
        );
      }

      const keyCommitment = ciphertext.subarray(0, KEY_COMMITMENT_LENGTH);
      const streamBody = ciphertext.subarray(KEY_COMMITMENT_LENGTH);
      if (
        !verifyKeyCommitment(
          keyCommitment,
          derivedKey,
          header.salt,
          header.nonce,
          aad,
        )
      ) {
        throw new KilitDocError(
          'AUTH_FAILED',
          'Kimlik doğrulama başarısız: CMT-4 anahtar taahhüdü eşleşmiyor.',
        );
      }

      const streamMode: StreamCipherMode =
        header.cipherId === KDOC_CIPHER_CASCADE_AES_XCHACHA
          ? 'cascade-aes-xchacha'
          : header.cipherId === KDOC_CIPHER_XCHACHA20_POLY1305
            ? 'xchacha20-poly1305'
            : 'aes-256-gcm';
      innerPayload = decryptStreamChunks(
        streamBody,
        derivedKey,
        header.salt,
        header.nonce,
        aad,
        keyCommitment,
        streamMode,
      );
    } else {
      innerPayload =
        header.cipherId === KDOC_CIPHER_CASCADE_AES_CHACHA
          ? decryptCascadeAesChaCha(
              ciphertext,
              derivedKey,
              header.salt,
              header.nonce,
              authTag,
              aad,
            )
          : decryptAes256Gcm(derivedKey, header.nonce, ciphertext, authTag, aad);
    }

    const isPadded =
      (header.version === KDOC_VERSION_2 || header.version === KDOC_VERSION_3) &&
      (header.flags & KDOC_FLAG_PADDED) !== 0;

    const { metadata, plaintext } = unpackAndVerifyInnerPayload(
      innerPayload,
      isPadded,
    );
    return {
      header,
      metadata,
      plaintext,
    };
  } finally {
    zeroize(combinedPasswordBuf, derivedKey, innerPayload);
  }
}

/**
 * Bir `.kdoc` kapsayıcısının 54 baytlık başlığını şifre çözmeden inceleyerek
 * sürüm, şifreleme modu, Argon2id profili, Keyfile 2FA ve PADME durumunu döndürür.
 */
export function inspectKdocContainer(
  containerBytes: Buffer | Uint8Array,
): KdocContainerInspection {
  const view = asBufferView(containerBytes);
  const header = parseKdocHeader(view);

  const expectedTotalSize =
    BigInt(KDOC_HEADER_SIZE) +
    header.ciphertextLength +
    BigInt(AES_GCM_AUTH_TAG_LENGTH);

  if (BigInt(view.byteLength) !== expectedTotalSize) {
    throw new KilitDocError(
      'CORRUPTED_CONTAINER',
      'Kapsayıcı boyutu başlık bilgisiyle eşleşmiyor; dosya kesik veya bozulmuş.',
    );
  }

  const cipherMode: KdocCipherMode =
    header.cipherId === KDOC_CIPHER_CASCADE_AES_XCHACHA
      ? 'cascade-aes-xchacha'
      : header.cipherId === KDOC_CIPHER_XCHACHA20_POLY1305
        ? 'xchacha20-poly1305'
        : header.cipherId === KDOC_CIPHER_CASCADE_AES_CHACHA
          ? 'cascade-aes-chacha'
          : 'aes-256-gcm';

  return {
    version: header.version,
    cipherMode,
    securityProfile: resolveSecurityProfileFromParams(
      header.kdfMemoryKiB,
      header.kdfIterations,
      header.kdfParallelism,
    ),
    memoryKiB: header.kdfMemoryKiB,
    iterations: header.kdfIterations,
    parallelism: header.kdfParallelism,
    requiresKeyfile:
      (header.version === KDOC_VERSION_2 || header.version === KDOC_VERSION_3) &&
      (header.flags & KDOC_FLAG_KEYFILE) !== 0,
    isPadded:
      (header.version === KDOC_VERSION_2 || header.version === KDOC_VERSION_3) &&
      (header.flags & KDOC_FLAG_PADDED) !== 0,
    totalSize: view.byteLength,
  };
}
