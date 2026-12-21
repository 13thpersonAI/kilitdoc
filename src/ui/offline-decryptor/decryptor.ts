import { argon2idAsync } from '@noble/hashes/argon2.js';

export const KDOC_HEADER_SIZE = 54;
export const KDOC_VERSION_1 = 0x0001;
export const KDOC_KDF_ARGON2ID = 0x01;
export const KDOC_CIPHER_AES_256_GCM = 0x01;
export const ARGON2ID_SALT_LENGTH = 16;
export const AES_GCM_NONCE_LENGTH = 12;
export const AES_GCM_AUTH_TAG_LENGTH = 16;
export const AES_256_KEY_LENGTH = 32;
export const KDOC_MAX_METADATA_BYTES = 64 * 1024;
export const KEY_MIN_LENGTH = 16;
export const KEY_MAX_INPUT_LENGTH = 256;
export const MAX_OFFLINE_CONTAINER_BYTES = 116 * 1024 * 1024; // 116 MiB üst sınır (100 MiB belge + PADME + başlık)
const OFFLINE_BACKOFF_MS: readonly number[] = [0, 500, 1500, 3000, 5000];

const ALLOWED_DOWNLOAD_MIME_TYPES: ReadonlySet<string> = new Set([
  'application/pdf',
  'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
  'application/msword',
  'text/plain',
  'text/markdown',
  'application/rtf',
  'text/csv',
]);

const DANGEROUS_DOWNLOAD_EXTENSIONS: ReadonlySet<string> = new Set([
  '.exe', '.bat', '.cmd', '.com', '.ps1', '.psm1', '.psd1',
  '.sh', '.bash', '.zsh', '.msi', '.msp', '.dll', '.so', '.dylib',
  '.js', '.mjs', '.cjs', '.jse', '.vbs', '.vbe', '.wsf', '.wsh',
  '.scr', '.pif', '.jar', '.app', '.dmg', '.pkg', '.hta', '.reg',
  '.lnk', '.url', '.inf', '.scf', '.cpl', '.chm', '.iso', '.img',
  '.vhd', '.vhdx', '.html', '.htm', '.xhtml', '.svg', '.svgz',
  '.xml', '.mht', '.mhtml', '.xsl', '.xslt', '.ps1xml', '.gadget', '.sct',
  // Android
  '.apk', '.apks', '.apkm', '.xapk', '.aab', '.dex',
  // iOS / macOS
  '.ipa', '.mobileconfig', '.provisionprofile', '.command', '.terminal',
  '.action', '.workflow', '.scpt', '.applescript', '.webloc', '.inetloc',
  // Linux / Sunucu / Çapraz-Platform
  '.desktop', '.appimage', '.deb', '.rpm', '.run',
  '.py', '.pyw', '.rb', '.pl', '.php', '.asp', '.aspx', '.jsp', '.swf',
]);

function resolveSafeDownloadMimeType(mimeType: string): string {
  const normalized = mimeType.trim().toLowerCase();
  return ALLOWED_DOWNLOAD_MIME_TYPES.has(normalized)
    ? normalized
    : 'application/octet-stream';
}

const KDOC_MAGIC_0 = 0x4b; // 'K'
const KDOC_MAGIC_1 = 0x44; // 'D'
const KDOC_MAGIC_2 = 0x4f; // 'O'
const KDOC_MAGIC_3 = 0x43; // 'C'

const ARGON2ID_MIN_MEMORY_KIB = 32;
const ARGON2ID_MAX_MEMORY_KIB = 262144; // 256 MiB DoS üst sınırı
const ARGON2ID_MIN_ITERATIONS = 1;
const ARGON2ID_MAX_ITERATIONS = 10;
const ARGON2ID_MIN_PARALLELISM = 1;
const ARGON2ID_MAX_PARALLELISM = 8;

const MAX_DOWNLOAD_FILENAME_LENGTH = 180;
const HEX_64_REGEX = /^[0-9a-fA-F]{64}$/;
const GROUPED_HYPHEN_KEY_PATTERN =
  /^[^\s-]{4}(?:-[^\s-]{4}){3,7}(?:-[^\s-]{1,4})?$/;
const WINDOWS_RESERVED_DEVICE_REGEX = /^(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])$/i;
const WINDOWS_FORBIDDEN_CHARS_REGEX = /[<>:"/\\|?*]/g;

export type OfflineDecryptErrorCode =
  | 'INVALID_FORMAT'
  | 'UNSUPPORTED_VERSION'
  | 'UNSUPPORTED_ALGORITHM'
  | 'CORRUPTED_CONTAINER'
  | 'AUTH_FAILED'
  | 'INTEGRITY_MISMATCH'
  | 'INVALID_KEY'
  | 'WEBCRYPTO_UNAVAILABLE';

export class OfflineDecryptError extends Error {
  public readonly code: OfflineDecryptErrorCode;

  public constructor(code: OfflineDecryptErrorCode, message: string) {
    super(message);
    this.name = 'OfflineDecryptError';
    this.code = code;
    Object.setPrototypeOf(this, new.target.prototype);
  }
}

export interface BrowserKdocHeader {
  readonly version: number;
  readonly flags: number;
  readonly kdfId: number;
  readonly cipherId: number;
  readonly kdfMemoryKiB: number;
  readonly kdfIterations: number;
  readonly kdfParallelism: number;
  readonly salt: Uint8Array<ArrayBuffer>;
  readonly nonce: Uint8Array<ArrayBuffer>;
  readonly ciphertextLength: bigint;
}

export interface BrowserDocumentMetadata {
  readonly originalName: string;
  readonly extension: string;
  readonly mimeType: string;
  readonly size: number;
  readonly sha256: string;
  readonly createdAt: string;
}

export interface BrowserDecryptedDocument {
  readonly header: BrowserKdocHeader;
  readonly metadata: BrowserDocumentMetadata;
  readonly plaintext: Uint8Array<ArrayBuffer>;
  readonly safeFileName: string;
}

export interface BrowserDecryptOptions {
  readonly onProgress?: (progress: number) => void;
}

function zeroizeBytes(
  ...buffers: ReadonlyArray<Uint8Array | null | undefined>
): void {
  for (const buf of buffers) {
    if (buf && buf.byteLength > 0) {
      buf.fill(0);
    }
  }
}

function copyToFreshUint8Array(slice: Uint8Array): Uint8Array<ArrayBuffer> {
  const out = new Uint8Array(new ArrayBuffer(slice.byteLength));
  out.set(slice);
  return out;
}

function bytesToHexLower(bytes: Uint8Array): string {
  let out = '';
  for (let i = 0; i < bytes.byteLength; i += 1) {
    const value = bytes[i] ?? 0;
    out += value.toString(16).padStart(2, '0');
  }
  return out;
}

function constantTimeHexEqual(a: string, b: string): boolean {
  const left = a.toLowerCase();
  const right = b.toLowerCase();
  if (left.length !== right.length) {
    return false;
  }
  let diff = 0;
  for (let i = 0; i < left.length; i += 1) {
    diff |= left.charCodeAt(i) ^ right.charCodeAt(i);
  }
  return diff === 0;
}

/**
 * 54 baytlık Big-Endian `.kdoc` başlığını tarayıcı uyumlu `DataView` / `Uint8Array`
 * kullanarak ayrıştırır ve DoS üst sınırlarını doğrular.
 */
export function parseKdocHeaderBrowser(bytes: Uint8Array): BrowserKdocHeader {
  if (
    bytes.byteLength >= 4 &&
    (bytes[0] !== KDOC_MAGIC_0 ||
      bytes[1] !== KDOC_MAGIC_1 ||
      bytes[2] !== KDOC_MAGIC_2 ||
      bytes[3] !== KDOC_MAGIC_3)
  ) {
    throw new OfflineDecryptError(
      'INVALID_FORMAT',
      'Geçersiz paket formatı: KDOC başlık imzası bulunamadı.',
    );
  }

  if (bytes.byteLength < KDOC_HEADER_SIZE) {
    throw new OfflineDecryptError(
      'CORRUPTED_CONTAINER',
      'Kapsayıcı başlığı kesik veya eksik.',
    );
  }

  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);

  const version = view.getUint16(4, false);
  if (version !== KDOC_VERSION_1) {
    throw new OfflineDecryptError(
      'UNSUPPORTED_VERSION',
      'Bu .kdoc sürümü desteklenmiyor.',
    );
  }

  const flags = view.getUint16(6, false);
  const kdfId = view.getUint8(8);
  const cipherId = view.getUint8(9);

  if (kdfId !== KDOC_KDF_ARGON2ID || cipherId !== KDOC_CIPHER_AES_256_GCM) {
    throw new OfflineDecryptError(
      'UNSUPPORTED_ALGORITHM',
      'Desteklenmeyen şifreleme veya anahtar türetme algoritması.',
    );
  }

  const kdfMemoryKiB = view.getUint32(10, false);
  const kdfIterations = view.getUint16(14, false);
  const kdfParallelism = view.getUint16(16, false);

  if (
    kdfParallelism < ARGON2ID_MIN_PARALLELISM ||
    kdfParallelism > ARGON2ID_MAX_PARALLELISM ||
    kdfIterations < ARGON2ID_MIN_ITERATIONS ||
    kdfIterations > ARGON2ID_MAX_ITERATIONS
  ) {
    throw new OfflineDecryptError(
      'CORRUPTED_CONTAINER',
      'Kapsayıcı anahtar türetme parametreleri güvenlik sınırları dışında.',
    );
  }

  const minRequiredMemory = Math.max(
    ARGON2ID_MIN_MEMORY_KIB,
    8 * kdfParallelism,
  );
  if (
    kdfMemoryKiB < minRequiredMemory ||
    kdfMemoryKiB > ARGON2ID_MAX_MEMORY_KIB
  ) {
    throw new OfflineDecryptError(
      'CORRUPTED_CONTAINER',
      'Kapsayıcı bellek maliyeti güvenlik sınırları dışında.',
    );
  }

  const salt = copyToFreshUint8Array(bytes.subarray(18, 34));
  const nonce = copyToFreshUint8Array(bytes.subarray(34, 46));
  const ciphertextLength = view.getBigUint64(46, false);

  if (
    ciphertextLength <= 0n ||
    ciphertextLength > BigInt(Number.MAX_SAFE_INTEGER)
  ) {
    throw new OfflineDecryptError(
      'CORRUPTED_CONTAINER',
      'Kapsayıcı şifreli yük uzunluğu geçersiz.',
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

const BASE64_LOOKUP = (() => {
  const table = new Int8Array(128);
  table.fill(-1);
  const alphabet =
    'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
  for (let i = 0; i < alphabet.length; i += 1) {
    table[alphabet.charCodeAt(i)] = i;
  }
  return table;
})();

const BASE64_DECODE_CHUNK_CHARS = 65536; // 4'ün katı, büyük dosyalarda bellek dostu parçalı çözme

/**
 * Büyük `.kdoc.html` yükleri için ara metin kopyası oluşturmadan, parçalı (chunked)
 * ve tek tahsisli Base64 çözücü.
 */
export function decodeBase64Chunked(base64Input: string): Uint8Array<ArrayBuffer> {
  if (typeof base64Input !== 'string') {
    throw new OfflineDecryptError(
      'CORRUPTED_CONTAINER',
      'Gömülü şifreli yük bulunamadı.',
    );
  }

  // Boşluk ve satır sonlarını temizleyerek tam çıktı boyutunu hesapla
  const cleaned = base64Input.replace(/[\r\n\t ]+/g, '');
  const len = cleaned.length;
  if (len === 0 || len % 4 !== 0) {
    throw new OfflineDecryptError(
      'CORRUPTED_CONTAINER',
      'Gömülü şifreli yük bozulmuş veya eksik.',
    );
  }

  let padding = 0;
  if (cleaned.charCodeAt(len - 1) === 61) {
    padding += 1;
  }
  if (cleaned.charCodeAt(len - 2) === 61) {
    padding += 1;
  }

  const outputLength = (len / 4) * 3 - padding;
  if (outputLength <= 0) {
    throw new OfflineDecryptError(
      'CORRUPTED_CONTAINER',
      'Gömülü şifreli yük boş.',
    );
  }
  if (outputLength > MAX_OFFLINE_CONTAINER_BYTES) {
    throw new OfflineDecryptError(
      'CORRUPTED_CONTAINER',
      'Gömülü şifreli yük izin verilen maksimum boyutu aşıyor.',
    );
  }

  const out = new Uint8Array(new ArrayBuffer(outputLength));
  let writeOffset = 0;

  for (
    let chunkStart = 0;
    chunkStart < len;
    chunkStart += BASE64_DECODE_CHUNK_CHARS
  ) {
    const chunkEnd = Math.min(len, chunkStart + BASE64_DECODE_CHUNK_CHARS);
    for (let i = chunkStart; i < chunkEnd; i += 4) {
      const c0 = cleaned.charCodeAt(i);
      const c1 = cleaned.charCodeAt(i + 1);
      const c2 = cleaned.charCodeAt(i + 2);
      const c3 = cleaned.charCodeAt(i + 3);

      const isLastQuad = i + 4 === len;
      const v0 = c0 < 128 ? (BASE64_LOOKUP[c0] ?? -1) : -1;
      const v1 = c1 < 128 ? (BASE64_LOOKUP[c1] ?? -1) : -1;
      const v2 =
        c2 === 61 && isLastQuad && padding === 2
          ? 0
          : c2 < 128
            ? (BASE64_LOOKUP[c2] ?? -1)
            : -1;
      const v3 =
        c3 === 61 && isLastQuad && padding >= 1
          ? 0
          : c3 < 128
            ? (BASE64_LOOKUP[c3] ?? -1)
            : -1;

      if (v0 < 0 || v1 < 0 || v2 < 0 || v3 < 0) {
        out.fill(0);
        throw new OfflineDecryptError(
          'CORRUPTED_CONTAINER',
          'Gömülü şifreli yük geçersiz Base64 karakteri içeriyor.',
        );
      }

      const triple = (v0 << 18) | (v1 << 12) | (v2 << 6) | v3;
      out[writeOffset] = (triple >>> 16) & 0xff;
      writeOffset += 1;
      if (writeOffset < outputLength) {
        out[writeOffset] = (triple >>> 8) & 0xff;
        writeOffset += 1;
      }
      if (writeOffset < outputLength) {
        out[writeOffset] = triple & 0xff;
        writeOffset += 1;
      }
    }
  }

  return out;
}

/**
 * 4'lü anahtar blok ayraçlarını (` - `, ` – `, ` — `, boşluklar ve düzenli grup tireleri)
 * güvenli biçimde temizler; anahtarın parçası olan tekil tireyi korur.
 */
export function sanitizeKeyInput(
  input: string,
  stripFormattingSeparators = true,
): string {
  const trimmed = input.replace(/[\r\n\t]+/g, '').trim();
  if (!stripFormattingSeparators) {
    return trimmed;
  }

  let cleaned = trimmed
    .replace(/\s*[\u2013\u2014]\s*/g, '')
    .replace(/\s+-\s+/g, '')
    .replace(/\s+/g, '');

  if (GROUPED_HYPHEN_KEY_PATTERN.test(cleaned)) {
    cleaned = cleaned.replace(/-/g, '');
  }

  return cleaned;
}

function stripControlChars(value: string): string {
  let out = '';
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code < 0x20 || (code >= 0x7f && code <= 0x9f)) {
      continue;
    }
    if (
      code === 0x061c ||
      (code >= 0x200b && code <= 0x200f) ||
      (code >= 0x202a && code <= 0x202e) ||
      (code >= 0x2066 && code <= 0x2069) ||
      code === 0xfeff
    ) {
      continue;
    }
    out += value[i];
  }
  return out;
}

/**
 * Tarayıcıdan indirilecek dosya adını path traversal, kontrol karakterleri,
 * Windows yasaklı karakterleri ve Windows cihaz adlarına karşı temizler.
 */
export function sanitizeDownloadFileName(
  rawName: string,
  fallbackExt = '',
): string {
  const safeFallbackExt = /^\.[a-zA-Z0-9]{1,12}$/.test(fallbackExt)
    ? fallbackExt.toLowerCase()
    : '';

  if (typeof rawName !== 'string' || rawName.trim().length === 0) {
    return `cozulen-belge${safeFallbackExt}`;
  }

  const withoutControls = stripControlChars(rawName).normalize('NFC');
  const segments = withoutControls.split(/[/\\]+/);
  const base = segments[segments.length - 1] ?? '';

  let cleaned = base.replace(WINDOWS_FORBIDDEN_CHARS_REGEX, '_');
  while (cleaned.includes('..')) {
    cleaned = cleaned.replace(/\.\./g, '_');
  }
  cleaned = cleaned.replace(/^[\s.]+|[\s.]+$/g, '');

  if (cleaned.length === 0 || /^_+$/.test(cleaned)) {
    return `cozulen-belge${safeFallbackExt}`;
  }

  const lastDot = cleaned.lastIndexOf('.');
  let stem = lastDot > 0 ? cleaned.slice(0, lastDot) : cleaned;
  let finalExt = lastDot > 0 ? cleaned.slice(lastDot).replace(/[\s.]+$/g, '') : '';

  if (stem.trim().length === 0) {
    stem = 'cozulen-belge';
    if (finalExt.length === 0) {
      finalExt = safeFallbackExt;
    }
  }

  const firstDotSegment = stem.split('.')[0] ?? stem;
  if (
    WINDOWS_RESERVED_DEVICE_REGEX.test(stem.trim()) ||
    WINDOWS_RESERVED_DEVICE_REGEX.test(firstDotSegment.trim())
  ) {
    stem = `doc_${stem}`;
  }

  let result = `${stem}${finalExt}`;
  if (result.length > MAX_DOWNLOAD_FILENAME_LENGTH) {
    const allowedStemLength = Math.max(
      1,
      MAX_DOWNLOAD_FILENAME_LENGTH - finalExt.length,
    );
    const trimmedStem =
      stem.slice(0, allowedStemLength).replace(/[\s.]+$/g, '') ||
      'cozulen-belge';
    result = `${trimmedStem}${finalExt}`;
  }

  if (DANGEROUS_DOWNLOAD_EXTENSIONS.has(finalExt.normalize('NFKC').toLowerCase())) {
    const suffix = '.blocked.txt';
    const allowedLen = Math.max(1, MAX_DOWNLOAD_FILENAME_LENGTH - suffix.length);
    const trimmed =
      result.slice(0, allowedLen).replace(/[\s.]+$/g, '') || 'cozulen-belge';
    return `${trimmed}${suffix}`;
  }

  return result;
}

/**
 * `.kdoc` ikili verisini tarayıcı ortamında `@noble/hashes` Argon2id (`argon2idAsync`)
 * ve Web Crypto API (`SubtleCrypto` AES-256-GCM + SHA-256) ile çözer ve doğrular.
 */
export async function decryptKdocInBrowser(
  kdocBytes: Uint8Array,
  accessKey: string,
  options: BrowserDecryptOptions = {},
): Promise<BrowserDecryptedDocument> {
  const header = parseKdocHeaderBrowser(kdocBytes);

  const expectedTotalSize =
    BigInt(KDOC_HEADER_SIZE) +
    header.ciphertextLength +
    BigInt(AES_GCM_AUTH_TAG_LENGTH);

  if (BigInt(kdocBytes.byteLength) !== expectedTotalSize) {
    zeroizeBytes(header.salt, header.nonce);
    throw new OfflineDecryptError(
      'CORRUPTED_CONTAINER',
      'Kapsayıcı boyutu başlık bilgisiyle eşleşmiyor; dosya kesik veya bozulmuş.',
    );
  }

  if (
    typeof accessKey !== 'string' ||
    accessKey.length === 0 ||
    accessKey.length > KEY_MAX_INPUT_LENGTH
  ) {
    zeroizeBytes(header.salt, header.nonce);
    throw new OfflineDecryptError(
      'INVALID_KEY',
      'Çözme işlemi için geçerli bir erişim anahtarı girilmelidir.',
    );
  }

  const subtle = globalThis.crypto?.subtle;
  if (!subtle) {
    zeroizeBytes(header.salt, header.nonce);
    throw new OfflineDecryptError(
      'WEBCRYPTO_UNAVAILABLE',
      'Tarayıcınız Web Crypto API (SubtleCrypto) desteğini bu bağlamda sağlamıyor. Lütfen güncel bir tarayıcı (Chrome, Edge, Firefox veya Safari) kullanın.',
    );
  }

  const passwordBytes = new TextEncoder().encode(accessKey);
  const aad = copyToFreshUint8Array(kdocBytes.subarray(0, KDOC_HEADER_SIZE));
  const ciphertextWithTag = copyToFreshUint8Array(
    kdocBytes.subarray(KDOC_HEADER_SIZE),
  );

  let derivedKey: Uint8Array<ArrayBuffer> | null = null;
  let innerBytes: Uint8Array<ArrayBuffer> | null = null;

  try {
    const argonOpts: {
      m: number;
      t: number;
      p: number;
      dkLen: number;
      version: number;
      asyncTick: number;
      onProgress?: (progress: number) => void;
    } = {
      m: header.kdfMemoryKiB,
      t: header.kdfIterations,
      p: header.kdfParallelism,
      dkLen: AES_256_KEY_LENGTH,
      version: 0x13,
      asyncTick: 16,
    };
    if (options.onProgress) {
      argonOpts.onProgress = options.onProgress;
    }

    derivedKey = await argon2idAsync(passwordBytes, header.salt, argonOpts);

    const cryptoKey = await subtle.importKey(
      'raw',
      derivedKey,
      { name: 'AES-GCM' },
      false,
      ['decrypt'],
    );
    // iOS/Android RAM baskısı ve heap ömrünü kısaltmak için ham anahtar baytlarını anında sıfırla
    zeroizeBytes(derivedKey);
    derivedKey = null;

    let decryptedBuffer: ArrayBuffer;
    try {
      decryptedBuffer = await subtle.decrypt(
        {
          name: 'AES-GCM',
          iv: header.nonce,
          additionalData: aad,
          tagLength: 128,
        },
        cryptoKey,
        ciphertextWithTag,
      );
    } catch {
      throw new OfflineDecryptError(
        'AUTH_FAILED',
        'Anahtar hatalı veya dosya bütünlüğü bozulmuş.',
      );
    }

    innerBytes = new Uint8Array(decryptedBuffer);
    if (innerBytes.byteLength < 6) {
      throw new OfflineDecryptError(
        'CORRUPTED_CONTAINER',
        'Çözülen iç yük geçerli üst veri yapısına sahip değil.',
      );
    }

    const innerView = new DataView(
      innerBytes.buffer,
      innerBytes.byteOffset,
      innerBytes.byteLength,
    );
    const metadataLength = innerView.getUint32(0, false);

    if (
      metadataLength < 2 ||
      metadataLength > KDOC_MAX_METADATA_BYTES ||
      4 + metadataLength > innerBytes.byteLength
    ) {
      throw new OfflineDecryptError(
        'CORRUPTED_CONTAINER',
        'Çözülen iç yükteki üst veri uzunluğu geçersiz.',
      );
    }

    let parsed: unknown;
    try {
      const metadataJson = new TextDecoder('utf-8', { fatal: true }).decode(
        innerBytes.subarray(4, 4 + metadataLength),
      );
      parsed = JSON.parse(metadataJson) as unknown;
    } catch {
      throw new OfflineDecryptError(
        'CORRUPTED_CONTAINER',
        'Çözülen belge üst verisi okunamadı.',
      );
    }

    if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
      throw new OfflineDecryptError(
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
      throw new OfflineDecryptError(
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

    const documentSlice = innerBytes.subarray(4 + metadataLength);
    if (documentSlice.byteLength !== size) {
      throw new OfflineDecryptError(
        'INTEGRITY_MISMATCH',
        'Çözülen belge boyutu üst veriyle eşleşmiyor.',
      );
    }

    const plaintext = copyToFreshUint8Array(documentSlice);
    const digestBuffer = await subtle.digest('SHA-256', plaintext);
    const actualSha256Hex = bytesToHexLower(new Uint8Array(digestBuffer));

    if (!constantTimeHexEqual(actualSha256Hex, sha256)) {
      plaintext.fill(0);
      throw new OfflineDecryptError(
        'INTEGRITY_MISMATCH',
        'Çözülen belgenin SHA-256 bütünlük doğrulaması başarısız oldu.',
      );
    }

    const safeFileName = sanitizeDownloadFileName(
      originalName,
      resolvedExt.startsWith('.') ? resolvedExt : '',
    );

    return {
      header,
      metadata: {
        originalName,
        extension: resolvedExt,
        mimeType: mimeType.trim().length > 0 ? mimeType : 'application/octet-stream',
        size,
        sha256: sha256.toLowerCase(),
        createdAt,
      },
      plaintext,
      safeFileName,
    };
  } finally {
    zeroizeBytes(
      passwordBytes,
      derivedKey,
      innerBytes,
      aad,
      ciphertextWithTag,
      header.salt,
      header.nonce,
    );
  }
}

function formatByteSize(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes < 0) {
    return '0 B';
  }
  if (bytes < 1024) {
    return `${Math.round(bytes)} B`;
  }
  if (bytes < 1024 * 1024) {
    return `${(bytes / 1024).toFixed(1)} KB`;
  }
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

function formatFingerprintShort(sha256: string): string {
  const cleaned = sha256.trim().toLowerCase();
  if (cleaned.length < 16) {
    return cleaned;
  }
  return `${cleaned.slice(0, 4)} ${cleaned.slice(4, 8)} … ${cleaned.slice(-8, -4)} ${cleaned.slice(-4)}`;
}

function mapOfflineErrorMessage(error: unknown): string {
  if (error instanceof OfflineDecryptError) {
    switch (error.code) {
      case 'WEBCRYPTO_UNAVAILABLE':
        return error.message;
      case 'INVALID_KEY':
        return 'Lütfen en az 16 karakter uzunluğunda geçerli tek seferlik erişim anahtarını girin.';
      case 'INVALID_FORMAT':
      case 'UNSUPPORTED_VERSION':
      case 'UNSUPPORTED_ALGORITHM':
        return 'Bu dosya geçerli veya desteklenen bir KilitDoc şifreli paketi değil.';
      case 'AUTH_FAILED':
      case 'CORRUPTED_CONTAINER':
      case 'INTEGRITY_MISMATCH':
        return 'Anahtar hatalı olabilir veya dosya aktarım sırasında bozulmuş olabilir. Lütfen tek seferlik anahtarı kontrol edip tekrar deneyin.';
    }
  }
  return 'Belge açılamadı. Lütfen anahtarı kontrol edip tekrar deneyin.';
}

/**
 * Bağımsız `.kdoc.html` dosyası tarayıcıda açıldığında DOM olaylarını bağlar.
 */
export function initOfflineDecryptor(): void {
  if (typeof document === 'undefined') {
    return;
  }

  const payloadEl = document.getElementById('kilitdoc-payload');
  const formEl = document.getElementById('kilitdoc-form') as HTMLFormElement | null;
  const keyInputEl = document.getElementById('kilitdoc-key') as HTMLInputElement | null;
  const toggleBtnEl = document.getElementById('kilitdoc-toggle-key') as HTMLButtonElement | null;
  const eyeOpenEl = document.getElementById('kilitdoc-eye-open');
  const eyeClosedEl = document.getElementById('kilitdoc-eye-closed');
  const autoCleanEl = document.getElementById('kilitdoc-auto-clean') as HTMLInputElement | null;
  const charBadgeEl = document.getElementById('kilitdoc-char-badge');
  const submitBtnEl = document.getElementById('kilitdoc-submit') as HTMLButtonElement | null;
  const loadingBoxEl = document.getElementById('kilitdoc-loading');
  const progressBarEl = document.getElementById('kilitdoc-progress-bar');
  const progressLabelEl = document.getElementById('kilitdoc-progress-label');
  const errorBoxEl = document.getElementById('kilitdoc-error');
  const errorMsgEl = document.getElementById('kilitdoc-error-msg');
  const successBoxEl = document.getElementById('kilitdoc-success');
  const successNameEl = document.getElementById('kilitdoc-success-name');
  const successMetaEl = document.getElementById('kilitdoc-success-meta');
  const successShaEl = document.getElementById('kilitdoc-success-sha');

  if (!payloadEl || !formEl || !keyInputEl || !submitBtnEl) {
    return;
  }

  let isBusy = false;
  let isHardLocked = false;
  let showKey = false;
  let consecutiveFailures = 0;
  let nextAttemptAllowedAt = 0;
  let activeDownloadUrl: string | null = null;

  const sleepMs = (ms: number): Promise<void> =>
    new Promise((resolve) => {
      const timerFn =
        typeof window !== 'undefined' && typeof window.setTimeout === 'function'
          ? window.setTimeout.bind(window)
          : setTimeout;
      timerFn(resolve, ms);
    });

  const setHidden = (el: HTMLElement | null, hidden: boolean): void => {
    if (!el) {
      return;
    }
    el.hidden = hidden;
  };

  const showError = (message: string): void => {
    setHidden(successBoxEl, true);
    if (errorMsgEl) {
      errorMsgEl.textContent = message;
    }
    setHidden(errorBoxEl, false);
  };

  const lockFormWithError = (message: string): void => {
    isHardLocked = true;
    keyInputEl.value = '';
    keyInputEl.disabled = true;
    if (autoCleanEl) {
      autoCleanEl.disabled = true;
    }
    if (toggleBtnEl) {
      toggleBtnEl.disabled = true;
    }
    submitBtnEl.disabled = true;
    showError(message);
  };

  // Reverse-tabnabbing savunması
  try {
    if (typeof window !== 'undefined' && 'opener' in window && window.opener) {
      window.opener = null;
    }
  } catch {
    // Çapraz-köken kısıtlamalarında sessizce yok say
  }

  // Clickjacking / iframe engeli (Sunucu & Mobil WebView)
  let isFramed = false;
  try {
    if (
      typeof window !== 'undefined' &&
      window.top &&
      window.self &&
      window.self !== window.top
    ) {
      isFramed = true;
    }
  } catch {
    isFramed = true;
  }

  if (isFramed) {
    lockFormWithError(
      'Güvenlik uyarısı: Bu şifreli paket bir çerçeve (iframe) içinde çalıştırılamaz. Lütfen dosyayı doğrudan cihazınızda bağımsız sekmede açın.',
    );
    return;
  }

  // Web sunucu barındırma işaretlemesi (HTTP/HTTPS)
  try {
    const protocol =
      typeof window !== 'undefined' && window.location
        ? window.location.protocol
        : '';
    if (protocol === 'http:' || protocol === 'https:') {
      formEl.setAttribute('data-hosted-origin', 'true');
    }
  } catch {
    // Yok say
  }

  // iOS WKWebView / Android WebView / güvensiz HTTP bağlamında erken WebCrypto kilidi
  if (!globalThis.crypto?.subtle) {
    lockFormWithError(
      'Güvenlik uyarısı: Bu tarayıcı bağlamında Web Crypto API (SubtleCrypto) kullanılamıyor (ör. şifresiz HTTP sunucu veya kısıtlı uygulama içi WebView). Lütfen dosyayı cihazınıza indirip Safari, Chrome veya KilitDoc ile yerel olarak açın.',
    );
    return;
  }

  const wipeKeyFieldOnUnload = (): void => {
    keyInputEl.value = '';
    showKey = false;
    keyInputEl.type = 'password';
    if (activeDownloadUrl) {
      try {
        URL.revokeObjectURL(activeDownloadUrl);
      } catch {
        // Yok say
      }
      activeDownloadUrl = null;
    }
    if (successNameEl) {
      successNameEl.textContent = '';
    }
    if (successMetaEl) {
      successMetaEl.textContent = '';
    }
    if (successShaEl) {
      successShaEl.textContent = '';
    }
    setHidden(successBoxEl, true);
  };

  if (
    typeof window !== 'undefined' &&
    typeof window.addEventListener === 'function'
  ) {
    window.addEventListener('beforeunload', wipeKeyFieldOnUnload);
    window.addEventListener('pagehide', wipeKeyFieldOnUnload);
  }

  const getEffectiveKey = (): string => {
    const shouldClean = autoCleanEl ? autoCleanEl.checked : true;
    return sanitizeKeyInput(keyInputEl.value, shouldClean);
  };

  const updateKeyState = (): void => {
    const cleaned = getEffectiveKey();
    const valid = cleaned.length >= KEY_MIN_LENGTH;

    if (charBadgeEl) {
      charBadgeEl.textContent = `${cleaned.length} / en az ${KEY_MIN_LENGTH} krk`;
      charBadgeEl.dataset['state'] =
        cleaned.length === 0 ? 'empty' : valid ? 'valid' : 'short';
    }
    submitBtnEl.disabled = isBusy || isHardLocked || !valid;
  };

  const setProgress = (percent: number, label: string): void => {
    const clamped = Math.max(0, Math.min(100, Math.round(percent)));
    if (progressBarEl) {
      progressBarEl.style.width = `${clamped}%`;
    }
    if (progressLabelEl) {
      progressLabelEl.textContent = label;
    }
  };

  const hideFeedback = (): void => {
    setHidden(errorBoxEl, true);
    setHidden(successBoxEl, true);
  };

  if (toggleBtnEl) {
    toggleBtnEl.addEventListener('click', () => {
      if (isBusy) {
        return;
      }
      showKey = !showKey;
      keyInputEl.type = showKey ? 'text' : 'password';
      toggleBtnEl.setAttribute('aria-pressed', showKey ? 'true' : 'false');
      toggleBtnEl.setAttribute(
        'aria-label',
        showKey ? 'Anahtarı gizle' : 'Anahtarı göster',
      );
      setHidden(eyeOpenEl, showKey);
      setHidden(eyeClosedEl, !showKey);
    });
  }

  keyInputEl.addEventListener('paste', (event: ClipboardEvent) => {
    const pasted = event.clipboardData?.getData('text');
    if (!pasted) {
      return;
    }
    event.preventDefault();
    const shouldClean = autoCleanEl ? autoCleanEl.checked : true;
    keyInputEl.value = sanitizeKeyInput(pasted, shouldClean);
    hideFeedback();
    updateKeyState();
  });

  keyInputEl.addEventListener('input', () => {
    hideFeedback();
    updateKeyState();
  });

  if (autoCleanEl) {
    autoCleanEl.addEventListener('change', () => {
      updateKeyState();
    });
  }

  formEl.addEventListener('submit', (event: SubmitEvent) => {
    event.preventDefault();
    if (isBusy || isHardLocked) {
      return;
    }

    const effectiveKey = getEffectiveKey();
    if (effectiveKey.length < KEY_MIN_LENGTH) {
      showError(
        `Tek seferlik erişim anahtarı en az ${KEY_MIN_LENGTH} karakter olmalıdır.`,
      );
      keyInputEl.focus();
      return;
    }

    const rawPayload = payloadEl.textContent ?? '';

    isBusy = true;
    keyInputEl.disabled = true;
    if (autoCleanEl) {
      autoCleanEl.disabled = true;
    }
    if (toggleBtnEl) {
      toggleBtnEl.disabled = true;
    }
    submitBtnEl.disabled = true;
    hideFeedback();
    setHidden(loadingBoxEl, false);
    setProgress(8, 'Şifreli paket bellekten okunuyor…');

    void (async () => {
      let kdocBytes: Uint8Array<ArrayBuffer> | null = null;
      let plaintext: Uint8Array<ArrayBuffer> | null = null;

      try {
        const remainingCooldownMs = nextAttemptAllowedAt - Date.now();
        if (remainingCooldownMs > 0) {
          setProgress(4, 'Güvenlik beklemesi uygulanıyor…');
          await sleepMs(remainingCooldownMs);
        }

        kdocBytes = decodeBase64Chunked(rawPayload);
        setProgress(16, 'Argon2id ile anahtar türetiliyor…');

        const result = await decryptKdocInBrowser(kdocBytes, effectiveKey, {
          onProgress: (fraction) => {
            const pct = 16 + fraction * 68;
            setProgress(
              pct,
              `Argon2id ile anahtar türetiliyor (%${Math.round(fraction * 100)})…`,
            );
          },
        });
        consecutiveFailures = 0;
        nextAttemptAllowedAt = 0;
        // Mobil cihaz RAM tasarrufu: şifreli kopyayı Blob öncesinde hemen sıfırla
        zeroizeBytes(kdocBytes);
        kdocBytes = null;

        plaintext = result.plaintext;
        setProgress(92, 'Bütünlük doğrulandı, belge indiriliyor…');

        const blob = new Blob([plaintext], {
          type: resolveSafeDownloadMimeType(result.metadata.mimeType),
        });
        const downloadUrl = URL.createObjectURL(blob);
        activeDownloadUrl = downloadUrl;

        try {
          const anchor = document.createElement('a');
          anchor.href = downloadUrl;
          anchor.download = result.safeFileName;
          anchor.rel = 'noopener';
          anchor.style.display = 'none';
          document.body.appendChild(anchor);
          anchor.click();
          anchor.remove();
        } finally {
          window.setTimeout(() => {
            if (activeDownloadUrl === downloadUrl) {
              activeDownloadUrl = null;
            }
            URL.revokeObjectURL(downloadUrl);
          }, 5000);
        }

        // Başarıda hassas anahtar giriş alanını temizle ve onay kartını göster
        keyInputEl.value = '';
        showKey = false;
        keyInputEl.type = 'password';
        if (toggleBtnEl) {
          toggleBtnEl.setAttribute('aria-pressed', 'false');
          toggleBtnEl.setAttribute('aria-label', 'Anahtarı göster');
        }
        setHidden(eyeOpenEl, false);
        setHidden(eyeClosedEl, true);

        if (successNameEl) {
          successNameEl.textContent = result.safeFileName;
        }
        if (successMetaEl) {
          const extLabel = result.metadata.extension
            ? ` · ${result.metadata.extension.toUpperCase()}`
            : '';
          successMetaEl.textContent = `${formatByteSize(result.metadata.size)}${extLabel}`;
        }
        if (successShaEl) {
          successShaEl.textContent = formatFingerprintShort(
            result.metadata.sha256,
          );
        }

        setProgress(100, 'Tamamlandı.');
        setHidden(successBoxEl, false);
      } catch (error: unknown) {
        if (
          error instanceof OfflineDecryptError &&
          (error.code === 'AUTH_FAILED' ||
            error.code === 'CORRUPTED_CONTAINER' ||
            error.code === 'INTEGRITY_MISMATCH')
        ) {
          consecutiveFailures += 1;
          const delayIdx = Math.min(
            consecutiveFailures,
            OFFLINE_BACKOFF_MS.length - 1,
          );
          const delayMs = OFFLINE_BACKOFF_MS[delayIdx] ?? 5000;
          nextAttemptAllowedAt = Date.now() + delayMs;
        }
        showError(mapOfflineErrorMessage(error));
        keyInputEl.focus();
      } finally {
        zeroizeBytes(plaintext, kdocBytes);
        isBusy = false;
        keyInputEl.disabled = false;
        if (autoCleanEl) {
          autoCleanEl.disabled = false;
        }
        if (toggleBtnEl) {
          toggleBtnEl.disabled = false;
        }
        setHidden(loadingBoxEl, true);
        updateKeyState();
      }
    })();
  });

  updateKeyState();
}
