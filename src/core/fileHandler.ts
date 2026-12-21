import crypto from 'node:crypto';
import { constants as fsConstants } from 'node:fs';
import fs from 'node:fs/promises';
import path from 'node:path';
import { KDOC_MAGIC_BYTES } from './container.js';
import { KilitDocError } from './errors.js';
import {
  extractKdocFromHtml,
  KDOC_HTML_EXTENSION,
  KDOC_HTML_MIME_TYPE,
} from './htmlPackager.js';

export const SUPPORTED_DOCUMENT_EXTENSIONS = [
  '.pdf',
  '.docx',
  '.doc',
  '.txt',
  '.md',
  '.rtf',
  '.csv',
] as const;

export type SupportedDocumentExtension =
  (typeof SUPPORTED_DOCUMENT_EXTENSIONS)[number];

export const KDOC_EXTENSION = '.kdoc' as const;

export const DOCUMENT_MIME_TYPES: Readonly<
  Record<SupportedDocumentExtension, string>
> = Object.freeze({
  '.pdf': 'application/pdf',
  '.docx':
    'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
  '.doc': 'application/msword',
  '.txt': 'text/plain',
  '.md': 'text/markdown',
  '.rtf': 'application/rtf',
  '.csv': 'text/csv',
});

export const KDOC_MIME_TYPE = 'application/vnd.kilitdoc.container' as const;

/**
 * Açıkça engellenen çalıştırılabilir / betik uzantıları (beyaz listeye ek derinlik savunması).
 */
export const BLOCKED_EXECUTABLE_EXTENSIONS: ReadonlySet<string> = new Set([
  '.exe',
  '.bat',
  '.cmd',
  '.com',
  '.ps1',
  '.psm1',
  '.psd1',
  '.sh',
  '.bash',
  '.zsh',
  '.msi',
  '.msp',
  '.dll',
  '.so',
  '.dylib',
  '.js',
  '.mjs',
  '.cjs',
  '.vbs',
  '.vbe',
  '.wsf',
  '.wsh',
  '.scr',
  '.pif',
  '.jar',
  '.app',
  '.dmg',
  '.pkg',
  '.hta',
  '.reg',
]);

export const DANGEROUS_DECRYPT_OUTPUT_EXTENSIONS: ReadonlySet<string> = new Set([
  ...BLOCKED_EXECUTABLE_EXTENSIONS,
  '.lnk',
  '.url',
  '.inf',
  '.scf',
  '.cpl',
  '.chm',
  '.iso',
  '.img',
  '.vhd',
  '.vhdx',
  '.html',
  '.htm',
  '.xhtml',
  '.svg',
  '.svgz',
  '.xml',
  '.mht',
  '.mhtml',
  '.xsl',
  '.xslt',
  '.ps1xml',
  '.jse',
  '.gadget',
  '.sct',
  // Android
  '.apk',
  '.apks',
  '.apkm',
  '.xapk',
  '.aab',
  '.dex',
  // iOS / macOS
  '.ipa',
  '.mobileconfig',
  '.provisionprofile',
  '.command',
  '.terminal',
  '.action',
  '.workflow',
  '.scpt',
  '.applescript',
  '.webloc',
  '.inetloc',
  // Linux / Sunucu / Çapraz-Platform
  '.desktop',
  '.appimage',
  '.deb',
  '.rpm',
  '.run',
  '.py',
  '.pyw',
  '.rb',
  '.pl',
  '.php',
  '.asp',
  '.aspx',
  '.jsp',
  '.swf',
]);

export const MAX_DOCUMENT_SIZE_BYTES = 100 * 1024 * 1024; // 100 MiB
export const MAX_KEYFILE_SIZE_BYTES = 64 * 1024 * 1024; // 64 MiB (2FA Keyfile üst sınırı)
export const MAX_KDOC_CONTAINER_SIZE_BYTES =
  MAX_DOCUMENT_SIZE_BYTES + 16 * 1024 * 1024; // 100 MiB belge + PADME dolgu + başlık + üst veri + kaskad etiket payı
export const MAX_KDOC_HTML_SIZE_BYTES =
  Math.ceil((MAX_KDOC_CONTAINER_SIZE_BYTES * 4) / 3) + 2 * 1024 * 1024; // Base64 + gömülü HTML/JS payı

const MAX_OUTPUT_FILENAME_LENGTH = 180;
const TEXT_VALIDATION_SAMPLE_BYTES = 64 * 1024;
const READ_CHUNK_SIZE_BYTES = 64 * 1024;

// Magic byte imzaları
const PDF_MAGIC = Buffer.from('%PDF-', 'ascii');
const MZ_MAGIC = Buffer.from([0x4d, 0x5a]);
const MACHO_MAGIC_LIST: ReadonlyArray<Buffer> = [
  Buffer.from([0xca, 0xfe, 0xba, 0xbe]),
  Buffer.from([0xcf, 0xfa, 0xed, 0xfe]),
  Buffer.from([0xfe, 0xed, 0xfa, 0xcf]),
];
const SHEBANG_MAGIC = Buffer.from([0x23, 0x21]);
const PDF_POLYGLOT_MARKUP_REGEX = /<(?:!doctype|html|script|svg|iframe|object)\b/i;
const ZIP_LOCAL_HEADER_MAGIC = Buffer.from([0x50, 0x4b, 0x03, 0x04]);
const ZIP_EMPTY_ARCHIVE_MAGIC = Buffer.from([0x50, 0x4b, 0x05, 0x06]);
const OLE2_MAGIC = Buffer.from([
  0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1,
]);
const RTF_MAGIC = Buffer.from('{\\rtf', 'ascii');
const UTF8_BOM = Buffer.from([0xef, 0xbb, 0xbf]);
const ELF_MAGIC = Buffer.from([0x7f, 0x45, 0x4c, 0x46]);

const WINDOWS_RESERVED_DEVICE_REGEX = /^(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])$/i;
const WINDOWS_FORBIDDEN_CHARS_REGEX = /[<>:"/\\|?*]/g;

export interface ValidatedDocumentMeta {
  readonly ext: SupportedDocumentExtension;
  readonly mimeType: string;
}

export interface ValidatedDocumentFile {
  readonly filePath: string;
  readonly name: string;
  readonly ext: SupportedDocumentExtension;
  readonly mimeType: string;
  readonly size: number;
  readonly buffer: Buffer;
}

export interface ValidatedKdocFile {
  readonly filePath: string;
  readonly name: string;
  readonly ext: typeof KDOC_EXTENSION | typeof KDOC_HTML_EXTENSION;
  readonly mimeType: typeof KDOC_MIME_TYPE | typeof KDOC_HTML_MIME_TYPE;
  readonly size: number;
  readonly buffer: Buffer;
}

export interface InspectedFileInfo {
  readonly filePath: string;
  readonly name: string;
  readonly ext: string;
  readonly mimeType: string;
  readonly size: number;
}

function normalizeExtension(extOrPath: string): string {
  const trimmed = extOrPath.trim();
  if (trimmed.length === 0) {
    return '';
  }
  if (trimmed.startsWith('.') && !trimmed.includes('/') && !trimmed.includes('\\')) {
    return trimmed.toLowerCase();
  }
  const base = path.win32.basename(trimmed);
  return path.win32.extname(base).toLowerCase();
}

export function isSupportedDocumentExtension(
  extOrPath: string,
): extOrPath is SupportedDocumentExtension {
  const ext = normalizeExtension(extOrPath);
  return Object.hasOwn(DOCUMENT_MIME_TYPES, ext);
}

export function isExecutableExtension(extOrPath: string): boolean {
  const ext = normalizeExtension(extOrPath);
  return BLOCKED_EXECUTABLE_EXTENSIONS.has(ext);
}

export function isKdocExtension(extOrPath: string): boolean {
  return normalizeExtension(extOrPath) === KDOC_EXTENSION;
}

export function isKdocHtmlExtension(extOrPath: string): boolean {
  const trimmed = extOrPath.trim();
  if (trimmed.length === 0) {
    return false;
  }
  const base = path.win32.basename(trimmed).toLowerCase();
  return base === KDOC_HTML_EXTENSION || base.endsWith(KDOC_HTML_EXTENSION);
}

export function getMimeTypeForExtension(extOrPath: string): string {
  if (isKdocHtmlExtension(extOrPath)) {
    return KDOC_HTML_MIME_TYPE;
  }
  const ext = normalizeExtension(extOrPath);
  if (ext === KDOC_EXTENSION) {
    return KDOC_MIME_TYPE;
  }
  if (Object.hasOwn(DOCUMENT_MIME_TYPES, ext)) {
    return DOCUMENT_MIME_TYPES[ext as SupportedDocumentExtension];
  }
  return 'application/octet-stream';
}

/**
 * Şifrelenecek belge uzantısını beyaz listeye ve çalıştırılabilir kara listesine göre doğrular.
 */
const WINDOWS_UNC_OR_DEVICE_REGEX = /^(\\\\|\/\/|\\?\?\\)/;
const WINDOWS_DRIVE_PREFIX_REGEX = /^[a-zA-Z]:/;
const WINDOWS_DRIVE_RELATIVE_REGEX = /^[a-zA-Z]:(?![\\/])/;

/**
 * Windows UNC ağ yollarını (`\\server\share`, `//server/share`, `\\?\UNC\...`),
 * NT nesne yöneticisi öneklerini (`\??\...`), cihaz ad alanlarını (`\\.\...`),
 * sürücü-göreli belirsiz yolları (`C:file.txt`), NTFS Alternate Data Streams
 * (`doc.pdf:$DATA`) ve null/kontrol karakterlerini kesin olarak reddeder.
 */
export function assertLocalSafeFilePath(rawPath: string): void {
  if (typeof rawPath !== 'string' || rawPath.trim().length === 0) {
    throw new KilitDocError(
      'INVALID_FILE_PATH',
      'Geçersiz dosya yolu belirtildi.',
    );
  }

  for (let i = 0; i < rawPath.length; i += 1) {
    const code = rawPath.charCodeAt(i);
    if (code < 0x20 || code === 0x7f) {
      throw new KilitDocError(
        'INVALID_FILE_PATH',
        'Dosya yolu geçersiz kontrol karakteri içeriyor.',
      );
    }
  }

  if (WINDOWS_UNC_OR_DEVICE_REGEX.test(rawPath)) {
    throw new KilitDocError(
      'INVALID_FILE_PATH',
      'Ağ (UNC) veya cihaz ad alanı yolları güvenlik gereği kabul edilmez.',
    );
  }

  if (WINDOWS_DRIVE_RELATIVE_REGEX.test(rawPath)) {
    throw new KilitDocError(
      'INVALID_FILE_PATH',
      'Sürücü-göreli belirsiz Windows dosya yolları güvenlik gereği kabul edilmez.',
    );
  }

  const withoutDrivePrefix = rawPath.replace(WINDOWS_DRIVE_PREFIX_REGEX, '');
  if (withoutDrivePrefix.includes(':')) {
    throw new KilitDocError(
      'INVALID_FILE_PATH',
      'NTFS alternatif veri akışı (ADS) içeren dosya yolları güvenlik gereği kabul edilmez.',
    );
  }
}

export function validateDocumentExtension(
  filePathOrName: string,
): ValidatedDocumentMeta {
  assertLocalSafeFilePath(filePathOrName);

  const ext = normalizeExtension(filePathOrName);
  if (BLOCKED_EXECUTABLE_EXTENSIONS.has(ext)) {
    throw new KilitDocError(
      'UNSUPPORTED_FILE_TYPE',
      'Çalıştırılabilir veya betik dosyaları güvenlik gereği şifrelenemez.',
    );
  }

  if (!Object.hasOwn(DOCUMENT_MIME_TYPES, ext)) {
    throw new KilitDocError(
      'UNSUPPORTED_FILE_TYPE',
      'Desteklenmeyen dosya uzantısı. Yalnızca PDF, DOCX, DOC, TXT, MD, RTF ve CSV belgeleri desteklenir.',
    );
  }

  const typedExt = ext as SupportedDocumentExtension;
  return {
    ext: typedExt,
    mimeType: DOCUMENT_MIME_TYPES[typedExt],
  };
}

/**
 * Çözülecek kapsayıcı dosyasının `.kdoc` veya `.kdoc.html` uzantılı olduğunu doğrular.
 */
export function validateKdocExtension(
  filePathOrName: string,
): typeof KDOC_EXTENSION | typeof KDOC_HTML_EXTENSION {
  assertLocalSafeFilePath(filePathOrName);

  if (isKdocHtmlExtension(filePathOrName)) {
    return KDOC_HTML_EXTENSION;
  }

  const ext = normalizeExtension(filePathOrName);
  if (ext !== KDOC_EXTENSION) {
    throw new KilitDocError(
      'UNSUPPORTED_FILE_TYPE',
      'Çözme işlemi için yalnızca .kdoc veya .kdoc.html uzantılı şifreli paketler kabul edilir.',
    );
  }

  return KDOC_EXTENSION;
}

/**
 * Dosya boyutunun sıfırdan büyük ve izin verilen üst sınır içinde olduğunu doğrular.
 */
export function validateFileSize(
  sizeBytes: number,
  maxBytes: number = MAX_DOCUMENT_SIZE_BYTES,
): void {
  if (
    typeof sizeBytes !== 'number' ||
    !Number.isSafeInteger(sizeBytes) ||
    sizeBytes < 0
  ) {
    throw new KilitDocError(
      'INVALID_FORMAT',
      'Dosya boyutu geçersiz.',
    );
  }

  if (sizeBytes === 0) {
    throw new KilitDocError(
      'EMPTY_FILE',
      'Boş (0 bayt) dosyalar işlenemez.',
    );
  }

  if (sizeBytes > maxBytes) {
    const maxMiB = Math.floor(maxBytes / (1024 * 1024));
    throw new KilitDocError(
      'FILE_TOO_LARGE',
      `Dosya boyutu izin verilen ${maxMiB} MiB üst sınırını aşıyor.`,
    );
  }
}

function startsWithBytes(
  data: Uint8Array,
  prefix: Uint8Array,
  offset = 0,
): boolean {
  if (offset < 0 || data.byteLength < offset + prefix.byteLength) {
    return false;
  }
  for (let i = 0; i < prefix.byteLength; i += 1) {
    if (data[offset + i] !== prefix[i]) {
      return false;
    }
  }
  return true;
}

function stripUtf8BomOffset(data: Uint8Array): number {
  return startsWithBytes(data, UTF8_BOM, 0) ? UTF8_BOM.byteLength : 0;
}

function trimTrailingIncompleteUtf8(slice: Uint8Array): Uint8Array {
  if (slice.byteLength === 0) {
    return slice;
  }
  // Örnekleme penceresi çok-baytlı UTF-8 karakterin ortasında kesildiyse son eksik diziyi kırp
  let end = slice.byteLength;
  const minScan = Math.max(0, end - 4);
  let leadIndex = end - 1;
  while (leadIndex >= minScan) {
    const b = slice[leadIndex];
    if (b === undefined) {
      break;
    }
    // Continuation byte: 10xxxxxx (0x80..0xBF)
    if ((b & 0xc0) !== 0x80) {
      let expectedLen = 1;
      if ((b & 0x80) === 0x00) {
        expectedLen = 1;
      } else if ((b & 0xe0) === 0xc0) {
        expectedLen = 2;
      } else if ((b & 0xf0) === 0xe0) {
        expectedLen = 3;
      } else if ((b & 0xf8) === 0xf0) {
        expectedLen = 4;
      }
      if (leadIndex + expectedLen > end) {
        end = leadIndex;
      }
      break;
    }
    leadIndex -= 1;
  }
  return slice.subarray(0, end);
}

function validateUtf8TextContent(data: Uint8Array): void {
  if (startsWithBytes(data, ELF_MAGIC, 0)) {
    throw new KilitDocError(
      'UNSUPPORTED_FILE_TYPE',
      'İkili/çalıştırılabilir içerik metin belgesi olarak kabul edilemez.',
    );
  }

  const isSampled = data.byteLength > TEXT_VALIDATION_SAMPLE_BYTES;
  const rawSample = isSampled
    ? data.subarray(0, TEXT_VALIDATION_SAMPLE_BYTES)
    : data;
  const sample = isSampled ? trimTrailingIncompleteUtf8(rawSample) : rawSample;

  for (let i = 0; i < sample.byteLength; i += 1) {
    if (sample[i] === 0x00) {
      throw new KilitDocError(
        'UNSUPPORTED_FILE_TYPE',
        'Metin belgesi geçersiz ikili bayt (null byte) içeriyor.',
      );
    }
  }

  const decoder = new TextDecoder('utf-8', { fatal: true });
  try {
    decoder.decode(sample);
  } catch {
    throw new KilitDocError(
      'UNSUPPORTED_FILE_TYPE',
      'Metin belgesi geçerli UTF-8 kodlamasına sahip değil.',
    );
  }
}

/**
 * Belge içeriğinin beyan edilen uzantıyla uyumlu temel dosya başlığına (magic bytes)
 * veya geçerli UTF-8 metin yapısına sahip olduğunu doğrular.
 */
export function validateDocumentContent(
  ext: SupportedDocumentExtension,
  data: Buffer | Uint8Array,
): void {
  if (data.byteLength === 0) {
    throw new KilitDocError(
      'EMPTY_FILE',
      'Boş belge içeriği doğrulanamaz.',
    );
  }

  switch (ext) {
    case '.pdf': {
      const scanLimit = Math.min(data.byteLength, 1024);
      const headerView = Buffer.from(data.buffer, data.byteOffset, scanLimit);
      const pdfIndex = headerView.indexOf(PDF_MAGIC);
      if (pdfIndex < 0) {
        throw new KilitDocError(
          'UNSUPPORTED_FILE_TYPE',
          'PDF dosyası geçerli %PDF- başlık imzasına sahip değil.',
        );
      }
      if (pdfIndex > 0) {
        const preamble = headerView.subarray(0, pdfIndex);
        const hasDangerousBinaryPreamble =
          startsWithBytes(preamble, MZ_MAGIC, 0) ||
          startsWithBytes(preamble, ELF_MAGIC, 0) ||
          startsWithBytes(preamble, ZIP_LOCAL_HEADER_MAGIC, 0) ||
          startsWithBytes(preamble, SHEBANG_MAGIC, 0) ||
          MACHO_MAGIC_LIST.some((magic) => startsWithBytes(preamble, magic, 0));
        const hasMarkupPolyglot = PDF_POLYGLOT_MARKUP_REGEX.test(
          preamble.toString('latin1'),
        );
        if (hasDangerousBinaryPreamble || hasMarkupPolyglot) {
          throw new KilitDocError(
            'UNSUPPORTED_FILE_TYPE',
            'PDF dosyası geçersiz veya çalıştırılabilir/polyglot ön ek içeriyor.',
          );
        }
      }
      return;
    }

    case '.docx': {
      const validZip =
        startsWithBytes(data, ZIP_LOCAL_HEADER_MAGIC, 0) ||
        startsWithBytes(data, ZIP_EMPTY_ARCHIVE_MAGIC, 0);
      if (!validZip) {
        throw new KilitDocError(
          'UNSUPPORTED_FILE_TYPE',
          'DOCX dosyası geçerli OOXML/ZIP başlık imzasına sahip değil.',
        );
      }
      return;
    }

    case '.doc': {
      const offset = stripUtf8BomOffset(data);
      const validDoc =
        startsWithBytes(data, OLE2_MAGIC, 0) ||
        startsWithBytes(data, RTF_MAGIC, offset);
      if (!validDoc) {
        throw new KilitDocError(
          'UNSUPPORTED_FILE_TYPE',
          'DOC dosyası geçerli OLE2/Word başlık imzasına sahip değil.',
        );
      }
      return;
    }

    case '.rtf': {
      const offset = stripUtf8BomOffset(data);
      if (!startsWithBytes(data, RTF_MAGIC, offset)) {
        throw new KilitDocError(
          'UNSUPPORTED_FILE_TYPE',
          'RTF dosyası geçerli {\\rtf başlık imzasına sahip değil.',
        );
      }
      return;
    }

    case '.txt':
    case '.md':
    case '.csv': {
      validateUtf8TextContent(data);
      return;
    }
  }
}

/**
 * `.kdoc` dosyasının ilk 4 baytında `KDOC` sihirli imzasını doğrular.
 */
export function validateKdocMagicBytes(data: Buffer | Uint8Array): void {
  if (!startsWithBytes(data, KDOC_MAGIC_BYTES, 0)) {
    throw new KilitDocError(
      'INVALID_FORMAT',
      'Seçilen dosya geçerli bir KilitDoc (.kdoc) başlık imzasına sahip değil.',
    );
  }
}

function stripControlChars(value: string): string {
  let out = '';
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    // ASCII kontrol (0x00..0x1F, 0x7F), C1 kontrol (0x80..0x9F)
    if (code < 0x20 || (code >= 0x7f && code <= 0x9f)) {
      continue;
    }
    // Unicode BiDi override/isolate ve zero-width spoofing karakterleri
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
 * Çözülen veya önerilen dosya adını path traversal (`..`, `/`, `\`), null byte,
 * kontrol karakterleri, Windows yasaklı karakterleri ve Windows cihaz adlarına
 * (`CON`, `PRN`, `AUX`, `NUL`, `COM1..9`, `LPT1..9`) karşı tamamen temizler.
 */
export function sanitizeOutputFileName(
  rawName: string,
  fallbackBase = 'belge',
  fallbackExt = '',
): string {
  const safeFallbackBase =
    fallbackBase.replace(/[^a-zA-Z0-9_-]/g, '') || 'belge';
  const safeFallbackExt = /^\.[a-zA-Z0-9]{1,12}$/.test(fallbackExt)
    ? fallbackExt.toLowerCase()
    : '';

  if (typeof rawName !== 'string' || rawName.trim().length === 0) {
    return `${safeFallbackBase}${safeFallbackExt}`;
  }

  // Null byte, kontrol karakterleri ve macOS/iOS NFD ayrışmış Unicode adlarını NFC'ye normalize et
  const withoutControls = stripControlChars(rawName).normalize('NFC');

  // Hem Windows (\) hem POSIX (/) yol ayırıcılarını dikkate alarak son segmenti al
  const winBase = path.win32.basename(withoutControls);
  const base = path.posix.basename(winBase);

  // Windows yasaklı karakterleri alt çizgiye dönüştür
  let cleaned = base.replace(WINDOWS_FORBIDDEN_CHARS_REGEX, '_');

  // Art arda gelen ".." dizilerini kır (ör. "..evil..pdf" -> "_evil_pdf")
  while (cleaned.includes('..')) {
    cleaned = cleaned.replace(/\.\./g, '_');
  }

  // Windows'ta güvenlik sorunu yaratan baştaki/sondaki nokta ve boşlukları temizle
  cleaned = cleaned.replace(/^[\s.]+|[\s.]+$/g, '');

  if (cleaned.length === 0 || /^_+$/.test(cleaned)) {
    return `${safeFallbackBase}${safeFallbackExt}`;
  }

  // Kök adı ve uzantıyı ayır
  const ext = path.posix.extname(cleaned);
  let stem = ext.length > 0 ? cleaned.slice(0, cleaned.length - ext.length) : cleaned;
  let finalExt = ext.replace(/[\s.]+$/g, '');

  // Yalnızca uzantı gibi görünen durum (ör. ".env" temizlendikten sonra stem boşsa)
  if (stem.trim().length === 0) {
    stem = safeFallbackBase;
    if (finalExt.length === 0) {
      finalExt = safeFallbackExt;
    }
  }

  // Windows yasaklı cihaz adları (CON, PRN, AUX, NUL, COM1..9, LPT1..9)
  // Nokta içeren alt bileşenlerde de Windows cihaz adı kuralı tetiklenebilir (ör. CON.txt.pdf)
  const firstDotSegment = stem.split('.')[0] ?? stem;
  if (
    WINDOWS_RESERVED_DEVICE_REGEX.test(stem.trim()) ||
    WINDOWS_RESERVED_DEVICE_REGEX.test(firstDotSegment.trim())
  ) {
    stem = `doc_${stem}`;
  }

  // Azami uzunluk koruması (uzantıyı koruyarak kırp)
  let result = `${stem}${finalExt}`;
  if (result.length > MAX_OUTPUT_FILENAME_LENGTH) {
    const allowedStemLength = Math.max(
      1,
      MAX_OUTPUT_FILENAME_LENGTH - finalExt.length,
    );
    result = `${stem.slice(0, allowedStemLength).replace(/[\s.]+$/g, '') || safeFallbackBase}${finalExt}`;
  }

  return result;
}

/**
 * Şifre çözme sonrası diske yazılacak dosya adını path traversal, BiDi override
 * ve çalıştırılabilir/aktif web uzantılarına (`.exe`, `.ps1`, `.lnk`, `.html`,
 * `.svg` vb.) karşı temizler ve nötralize eder.
 */
export function sanitizeDecryptedFileName(
  rawName: string,
  fallbackBase = 'cozulen-belge',
  fallbackExt = '',
): string {
  const sanitized = sanitizeOutputFileName(rawName, fallbackBase, fallbackExt);
  const ext = path.posix.extname(sanitized).normalize('NFKC').toLowerCase();
  if (DANGEROUS_DECRYPT_OUTPUT_EXTENSIONS.has(ext)) {
    const suffix = '.blocked.txt';
    const allowedLen = Math.max(1, MAX_OUTPUT_FILENAME_LENGTH - suffix.length);
    const trimmed =
      sanitized.slice(0, allowedLen).replace(/[\s.]+$/g, '') || 'cozulen-belge';
    return `${trimmed}${suffix}`;
  }
  return sanitized;
}

/**
 * Temizlenmiş dosya adının hedef dizin dışına kaçmadığını `path.resolve()` ile doğrular.
 */
export function resolveSafeOutputPath(
  targetDir: string,
  sanitizedFileName: string,
): string {
  assertLocalSafeFilePath(targetDir);

  if (
    typeof sanitizedFileName !== 'string' ||
    sanitizedFileName.trim().length === 0 ||
    sanitizedFileName.includes('\0') ||
    sanitizedFileName.includes('/') ||
    sanitizedFileName.includes('\\') ||
    sanitizedFileName === '.' ||
    sanitizedFileName === '..' ||
    path.win32.basename(sanitizedFileName) !== sanitizedFileName
  ) {
    throw new KilitDocError(
      'INVALID_FILE_PATH',
      'Çıktı dosya adı geçersiz yol bileşeni içeriyor.',
    );
  }

  const resolvedDir = path.resolve(targetDir);
  const resolvedTarget = path.resolve(resolvedDir, sanitizedFileName);
  const relative = path.relative(resolvedDir, resolvedTarget);

  if (
    relative.length === 0 ||
    relative === '.' ||
    relative === '..' ||
    relative.startsWith(`..${path.sep}`) ||
    relative.startsWith('../') ||
    relative.startsWith('..\\') ||
    path.isAbsolute(relative) ||
    relative.includes(path.sep) ||
    relative.includes('/') ||
    relative.includes('\\')
  ) {
    throw new KilitDocError(
      'INVALID_FILE_PATH',
      'Hedef dosya yolu seçilen dizin sınırlarının dışına çıkamaz.',
    );
  }

  return resolvedTarget;
}

/**
 * CSPRNG (`crypto.randomBytes(3)`) ile anonim dış kapsayıcı adı üretir:
 * `belge_<6-hex>.kdoc` veya `belge_<6-hex>.kdoc.html`.
 */
export function generateAnonymousKdocFileName(
  extension: typeof KDOC_EXTENSION | typeof KDOC_HTML_EXTENSION = KDOC_EXTENSION,
): string {
  const randomHex = crypto.randomBytes(3).toString('hex');
  return `belge_${randomHex}${extension}`;
}

/**
 * Şifreleme sonrası kaydetme diyalogu için güvenli `.kdoc` veya `.kdoc.html`
 * varsayılan dosya adı üretir.
 */
export function buildDefaultKdocFileName(
  inputFileName: string,
  anonymousOutputName: boolean,
  outputFormat: 'kdoc' | 'kdoc-html' = 'kdoc',
): string {
  const targetExtension =
    outputFormat === 'kdoc-html' ? KDOC_HTML_EXTENSION : KDOC_EXTENSION;

  if (anonymousOutputName) {
    return generateAnonymousKdocFileName(targetExtension);
  }
  const sanitizedInput = sanitizeOutputFileName(inputFileName, 'belge');
  const ext = path.posix.extname(sanitizedInput);
  const stem =
    ext.length > 0
      ? sanitizedInput.slice(0, sanitizedInput.length - ext.length)
      : sanitizedInput;
  const safeStem = sanitizeOutputFileName(stem, 'belge');
  return `${safeStem}${targetExtension}`;
}

/**
 * Aynı dizinde benzersiz bir geçici dosyaya (`wx` + `0o600`) yazar, `sync()` ile diske
 * boşaltır ve atomik `rename` ile hedefe taşır. Hata anında geçici artığı temizler.
 */
export async function writeFileAtomic(
  targetPath: string,
  data: Buffer | Uint8Array,
): Promise<void> {
  assertLocalSafeFilePath(targetPath);

  const resolvedTarget = path.resolve(targetPath);

  try {
    const existingStats = await fs.lstat(resolvedTarget);
    if (existingStats.isSymbolicLink() || existingStats.isDirectory()) {
      throw new KilitDocError(
        'INVALID_FILE_PATH',
        'Hedef konum bir sembolik bağlantı veya dizin olamaz.',
      );
    }
  } catch (error: unknown) {
    if (error instanceof KilitDocError) {
      throw error;
    }
    const errCode =
      typeof error === 'object' && error !== null && 'code' in error
        ? String((error as { code?: unknown }).code ?? '')
        : '';
    if (errCode !== 'ENOENT') {
      throw new KilitDocError(
        'FILE_IO_ERROR',
        'Hedef konum doğrulanamadı.',
      );
    }
  }

  const dir = path.dirname(resolvedTarget);
  const baseName = path.basename(resolvedTarget);
  const randomSuffix = crypto.randomBytes(8).toString('hex');
  const tempPath = path.join(dir, `${baseName}.tmp-${randomSuffix}`);

  let handle: fs.FileHandle | null = null;
  let tempCreated = false;

  try {
    handle = await fs.open(tempPath, 'wx', 0o600);
    tempCreated = true;
    await handle.writeFile(data);
    await handle.sync();
    await handle.close();
    handle = null;

    // Yeniden adlandırma hemen öncesinde hedefin sembolik bağlantıya/dizine çevrilmediğini doğrula (TOCTOU savunması)
    try {
      const preRenameStats = await fs.lstat(resolvedTarget);
      if (preRenameStats.isSymbolicLink() || preRenameStats.isDirectory()) {
        throw new KilitDocError(
          'INVALID_FILE_PATH',
          'Hedef konum bir sembolik bağlantı veya dizin olamaz.',
        );
      }
    } catch (error: unknown) {
      if (error instanceof KilitDocError) {
        throw error;
      }
      const errCode =
        typeof error === 'object' && error !== null && 'code' in error
          ? String((error as { code?: unknown }).code ?? '')
          : '';
      if (errCode !== 'ENOENT') {
        throw new KilitDocError(
          'FILE_IO_ERROR',
          'Hedef konum doğrulanamadı.',
        );
      }
    }

    await fs.rename(tempPath, resolvedTarget);
    tempCreated = false;
  } catch (error: unknown) {
    if (handle !== null) {
      await handle.close().catch(() => undefined);
    }
    if (tempCreated) {
      await fs.unlink(tempPath).catch(() => undefined);
    }
    if (error instanceof KilitDocError) {
      throw error;
    }
    throw new KilitDocError(
      'FILE_IO_ERROR',
      'Dosya atomik olarak diske yazılamadı. Hedef konumun yazılabilir olduğundan emin olun.',
    );
  }
}

async function readRegularFileWithinLimit(
  filePath: string,
  maxBytes: number,
): Promise<{ readonly resolvedPath: string; readonly buffer: Buffer; readonly size: number }> {
  assertLocalSafeFilePath(filePath);

  const resolvedPath = path.resolve(filePath);
  let handle: fs.FileHandle | null = null;
  const chunks: Buffer[] = [];

  try {
    const lstats = await fs.lstat(resolvedPath, { bigint: true });
    if (lstats.isSymbolicLink()) {
      throw new KilitDocError(
        'INVALID_FILE_PATH',
        'Sembolik bağlantılar (symlink) güvenlik gereği işlenemez.',
      );
    }
    if (!lstats.isFile()) {
      throw new KilitDocError(
        'INVALID_FILE_PATH',
        'Seçilen yol düzenli bir dosya değil.',
      );
    }

    const openFlags =
      fsConstants.O_RDONLY |
      (process.platform !== 'win32' && typeof fsConstants.O_NOFOLLOW === 'number'
        ? fsConstants.O_NOFOLLOW
        : 0);
    handle = await fs.open(resolvedPath, openFlags);

    const fstats = await handle.stat({ bigint: true });
    if (!fstats.isFile()) {
      throw new KilitDocError(
        'INVALID_FILE_PATH',
        'Seçilen yol düzenli bir dosya değil.',
      );
    }

    // TOCTOU symlink/dosya değişimi kimlik doğrulaması (dev + ino)
    if (
      lstats.ino !== 0n &&
      fstats.ino !== 0n &&
      (lstats.ino !== fstats.ino || lstats.dev !== fstats.dev)
    ) {
      throw new KilitDocError(
        'INVALID_FILE_PATH',
        'Dosya okuma sırasında değiştirildi (TOCTOU koruması).',
      );
    }

    if (fstats.size > BigInt(maxBytes)) {
      validateFileSize(maxBytes + 1, maxBytes);
    }
    validateFileSize(Number(fstats.size), maxBytes);

    // Sınırlı parçalı okuma (büyüyen dosya OOM DoS koruması)
    let totalRead = 0;
    while (true) {
      const remainingAllowance = maxBytes - totalRead;
      const toRequest =
        remainingAllowance > 0
          ? Math.min(READ_CHUNK_SIZE_BYTES, remainingAllowance + 1)
          : 1;
      const chunk = Buffer.allocUnsafe(toRequest);
      const { bytesRead } = await handle.read(chunk, 0, toRequest, null);
      if (bytesRead === 0) {
        chunk.fill(0);
        break;
      }
      totalRead += bytesRead;
      if (totalRead > maxBytes) {
        chunk.fill(0);
        validateFileSize(maxBytes + 1, maxBytes);
      }
      chunks.push(bytesRead === chunk.byteLength ? chunk : chunk.subarray(0, bytesRead));
    }

    validateFileSize(totalRead, maxBytes);
    const buffer = Buffer.concat(chunks, totalRead);
    for (const part of chunks) {
      part.fill(0);
    }
    chunks.length = 0;

    return {
      resolvedPath,
      buffer,
      size: buffer.byteLength,
    };
  } catch (error: unknown) {
    for (const part of chunks) {
      part.fill(0);
    }
    chunks.length = 0;
    if (error instanceof KilitDocError) {
      throw error;
    }
    throw new KilitDocError(
      'FILE_IO_ERROR',
      'Dosya okunamadı veya erişim izni reddedildi.',
    );
  } finally {
    if (handle !== null) {
      await handle.close().catch(() => undefined);
    }
  }
}

/**
 * Şifrelenecek belgeyi uzantı beyaz listesi, boyut sınırı ve içerik (magic bytes / UTF-8)
 * doğrulamalarıyla güvenli biçimde belleğe okur.
 */
export async function readValidatedDocumentFile(
  filePath: string,
  maxBytes: number = MAX_DOCUMENT_SIZE_BYTES,
): Promise<ValidatedDocumentFile> {
  const { ext, mimeType } = validateDocumentExtension(filePath);
  const { resolvedPath, buffer, size } = await readRegularFileWithinLimit(
    filePath,
    maxBytes,
  );

  try {
    validateDocumentContent(ext, buffer);
  } catch (error: unknown) {
    buffer.fill(0);
    throw error;
  }

  return {
    filePath: resolvedPath,
    name: path.basename(resolvedPath),
    ext,
    mimeType,
    size,
    buffer,
  };
}

/**
 * Çözülecek `.kdoc` veya `.kdoc.html` kapsayıcı dosyasını uzantı, boyut sınırı
 * ve `KDOC` magic bytes doğrulamalarıyla güvenli biçimde okur.
 */
export async function readValidatedKdocFile(
  filePath: string,
  maxBytes?: number,
): Promise<ValidatedKdocFile> {
  const ext = validateKdocExtension(filePath);
  const effectiveMaxBytes =
    maxBytes ??
    (ext === KDOC_HTML_EXTENSION
      ? MAX_KDOC_HTML_SIZE_BYTES
      : MAX_KDOC_CONTAINER_SIZE_BYTES);
  const { resolvedPath, buffer, size } = await readRegularFileWithinLimit(
    filePath,
    effectiveMaxBytes,
  );

  if (ext === KDOC_HTML_EXTENSION) {
    let kdocBuffer: Buffer | null = null;
    try {
      const htmlText = buffer.toString('utf8');
      const extracted = extractKdocFromHtml(htmlText);
      kdocBuffer = Buffer.from(
        extracted.buffer,
        extracted.byteOffset,
        extracted.byteLength,
      );
      validateKdocMagicBytes(kdocBuffer);
    } catch (error: unknown) {
      kdocBuffer?.fill(0);
      throw error;
    } finally {
      buffer.fill(0);
    }

    return {
      filePath: resolvedPath,
      name: path.basename(resolvedPath),
      ext,
      mimeType: KDOC_HTML_MIME_TYPE,
      size,
      buffer: kdocBuffer,
    };
  }

  try {
    validateKdocMagicBytes(buffer);
  } catch (error: unknown) {
    buffer.fill(0);
    throw error;
  }

  return {
    filePath: resolvedPath,
    name: path.basename(resolvedPath),
    ext,
    mimeType: KDOC_MIME_TYPE,
    size,
    buffer,
  };
}

/**
 * Seçim diyalogundan dönen dosyanın metadata bilgilerini (içeriği tam okumadan) doğrular.
 */
export async function inspectSelectableFile(
  filePath: string,
  mode: 'encrypt' | 'decrypt',
): Promise<InspectedFileInfo> {
  let ext: string;
  let mimeType: string;
  let maxBytes: number;
  if (mode === 'encrypt') {
    const meta = validateDocumentExtension(filePath);
    ext = meta.ext;
    mimeType = meta.mimeType;
    maxBytes = MAX_DOCUMENT_SIZE_BYTES;
  } else {
    ext = validateKdocExtension(filePath);
    mimeType =
      ext === KDOC_HTML_EXTENSION ? KDOC_HTML_MIME_TYPE : KDOC_MIME_TYPE;
    maxBytes =
      ext === KDOC_HTML_EXTENSION
        ? MAX_KDOC_HTML_SIZE_BYTES
        : MAX_KDOC_CONTAINER_SIZE_BYTES;
  }

  const resolvedPath = path.resolve(filePath);
  let stats: Awaited<ReturnType<typeof fs.lstat>>;
  try {
    stats = await fs.lstat(resolvedPath);
  } catch {
    throw new KilitDocError(
      'FILE_IO_ERROR',
      'Seçilen dosya okunamadı veya bulunamadı.',
    );
  }

  if (stats.isSymbolicLink()) {
    throw new KilitDocError(
      'INVALID_FILE_PATH',
      'Sembolik bağlantılar (symlink) güvenlik gereği işlenemez.',
    );
  }

  if (!stats.isFile()) {
    throw new KilitDocError(
      'INVALID_FILE_PATH',
      'Seçilen yol düzenli bir dosya değil.',
    );
  }

  validateFileSize(stats.size, maxBytes);

  return {
    filePath: resolvedPath,
    name: path.basename(resolvedPath),
    ext,
    mimeType,
    size: stats.size,
  };
}

/**
 * 2. faktör anahtar dosyası (Keyfile) olarak kullanılacak herhangi bir düzenli dosyayı
 * (boş olmayan, <= 64 MiB) güvenli biçimde belleğe okur.
 * Dönen tampon çağıranca kullanım sonrası `zeroize` edilmelidir.
 */
export async function readKeyfileBytes(
  filePath: string,
  maxBytes: number = MAX_KEYFILE_SIZE_BYTES,
): Promise<Buffer> {
  const { buffer } = await readRegularFileWithinLimit(filePath, maxBytes);
  return buffer;
}
