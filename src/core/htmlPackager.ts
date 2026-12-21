import {
  KDOC_HEADER_SIZE,
  parseKdocHeader,
} from './container.js';
import { AES_GCM_AUTH_TAG_LENGTH } from './cipher.js';
import { KilitDocError } from './errors.js';
import { OFFLINE_DECRYPTOR_SCRIPT } from './generated/offlineDecryptorBundle.js';
import {
  CANONICAL_OFFLINE_CSP,
  OFFLINE_PAYLOAD_SCRIPT_ID,
  renderOfflineDecryptorHtml,
} from '../ui/offline-decryptor/template.js';

export { CANONICAL_OFFLINE_CSP } from '../ui/offline-decryptor/template.js';

export const KDOC_HTML_EXTENSION = '.kdoc.html' as const;
export const KDOC_HTML_MIME_TYPE = 'text/html' as const;
export const KDOC_HTML_PAYLOAD_ELEMENT_ID = OFFLINE_PAYLOAD_SCRIPT_ID;

export interface PackageToOfflineHtmlOptions {
  readonly documentLabel?: string;
}

const CANONICAL_CSP_META_TAG = `<meta http-equiv="Content-Security-Policy" content="${CANONICAL_OFFLINE_CSP}">`;
const STRICT_BASE64_REGEX = /^[A-Za-z0-9+/]*={0,2}$/;

const FORBIDDEN_OFFLINE_HTML_PATTERNS: ReadonlyArray<{
  readonly name: string;
  readonly regex: RegExp;
}> = [
  { name: 'http-url', regex: new RegExp('ht' + 'tp://', 'i') },
  { name: 'https-url', regex: new RegExp('ht' + 'tps://', 'i') },
  { name: 'network-api-call', regex: new RegExp('\\bfet' + 'ch\\s*\\(', 'i') },
  { name: 'XMLHttpRequest', regex: /\bXMLHttpRequest\b/i },
  { name: 'WebSocket', regex: /\bWebSocket\b/i },
  { name: 'EventSource', regex: /\bEventSource\b/i },
  { name: 'sendBeacon', regex: /\bsendBeacon\b/i },
  { name: 'javascript-uri', regex: /\bjavascript\s*:/i },
  { name: 'vbscript-uri', regex: /\bvbscript\s*:/i },
  { name: 'meta-refresh', regex: /<meta\b[^>]+http-equiv\s*=\s*["']?refresh\b/i },
  { name: 'dynamic-import', regex: /\bimport\s*\(/ },
  { name: 'web-worker', regex: /\bnew\s+Worker\s*\(/ },
  { name: 'eval-call', regex: /\beval\s*\(/ },
  { name: 'new-function', regex: /\bnew\s+Function\b/ },
  { name: 'inner-html', regex: /\binnerHTML\b/ },
  { name: 'outer-html', regex: /\bouterHTML\b/ },
  { name: 'document-write', regex: /\bdocument\.write\s*\(/ },
  { name: 'insert-adjacent-html', regex: /\binsertAdjacentHTML\b/ },
  { name: 'local-storage', regex: /\blocalStorage\b/ },
  { name: 'session-storage', regex: /\bsessionStorage\b/ },
  { name: 'indexed-db', regex: /\bindexedDB\b/ },
  { name: 'document-cookie', regex: /\bdocument\.cookie\b/ },
];

function wrapBase64Lines(base64: string, lineLength = 76): string {
  if (base64.length <= lineLength) {
    return base64;
  }
  const chunks: string[] = [];
  for (let i = 0; i < base64.length; i += lineLength) {
    chunks.push(base64.slice(i, i + lineLength));
  }
  return chunks.join('\n');
}

function validateKdocContainerBytes(kdocBytes: Buffer | Uint8Array): void {
  const header = parseKdocHeader(kdocBytes);
  const expectedSize =
    BigInt(KDOC_HEADER_SIZE) +
    header.ciphertextLength +
    BigInt(AES_GCM_AUTH_TAG_LENGTH);

  if (BigInt(kdocBytes.byteLength) !== expectedSize) {
    throw new KilitDocError(
      'CORRUPTED_CONTAINER',
      'Kapsayıcı boyutu başlık bilgisiyle eşleşmiyor; geçersiz .kdoc verisi paketlenemez.',
    );
  }
}

/**
 * Üretilen `.kdoc.html` çıktısının zorunlu CSP ağ yalıtımını taşıdığını ve
 * hiçbir harici URL veya ağ API'si içermediğini çalışma zamanında doğrular.
 */
export function assertOfflineHtmlSecurity(html: string): void {
  if (!html.includes(CANONICAL_CSP_META_TAG)) {
    throw new KilitDocError(
      'INVALID_FORMAT',
      'Üretilen çevrimdışı HTML paketinde zorunlu Content-Security-Policy etiketi eksik.',
    );
  }

  for (const rule of FORBIDDEN_OFFLINE_HTML_PATTERNS) {
    if (rule.regex.test(html)) {
      throw new KilitDocError(
        'INVALID_FORMAT',
        `Üretilen çevrimdışı HTML paketi güvenlik denetiminden geçemedi (${rule.name}).`,
      );
    }
  }
}

/**
 * İkili `.kdoc` kapsayıcısını sıfır-kurulum, tek dosya ve katı CSP ağ yalıtımlı
 * çevrimdışı `.kdoc.html` paketine dönüştürür.
 */
export function packageToOfflineHtml(
  kdocBytes: Buffer | Uint8Array,
  options: PackageToOfflineHtmlOptions = {},
): string {
  if (!(kdocBytes instanceof Uint8Array) || kdocBytes.byteLength === 0) {
    throw new KilitDocError(
      'INVALID_FORMAT',
      'HTML paketleme için geçerli ve boş olmayan .kdoc verisi gereklidir.',
    );
  }

  validateKdocContainerBytes(kdocBytes);

  const view = Buffer.isBuffer(kdocBytes)
    ? kdocBytes
    : Buffer.from(kdocBytes.buffer, kdocBytes.byteOffset, kdocBytes.byteLength);
  const rawBase64 = view.toString('base64');
  const wrappedBase64 = wrapBase64Lines(rawBase64);

  const templateInput: {
    base64Payload: string;
    inlineScript: string;
    documentLabel?: string;
  } = {
    base64Payload: wrappedBase64,
    inlineScript: OFFLINE_DECRYPTOR_SCRIPT,
  };
  if (options.documentLabel !== undefined) {
    templateInput.documentLabel = options.documentLabel;
  }

  const html = renderOfflineDecryptorHtml(templateInput);
  assertOfflineHtmlSecurity(html);
  return html;
}

/**
 * Bir `.kdoc.html` çevrimdışı paketi içindeki gömülü ikili `.kdoc` kapsayıcısını
 * bayt-bayt geri çıkarır ve başlık bütünlüğünü doğrular.
 */
export function extractKdocFromHtml(html: string): Uint8Array {
  if (typeof html !== 'string' || html.length === 0) {
    throw new KilitDocError(
      'INVALID_FORMAT',
      'Geçersiz veya boş .kdoc.html içeriği.',
    );
  }

  const openMatches = [
    ...html.matchAll(
      /<script\b[^>]*\bid\s*=\s*(?:"kilitdoc-payload"|'kilitdoc-payload')[^>]*>/gi,
    ),
  ];
  const openMatch = openMatches[0];
  if (!openMatch || openMatch.index === undefined) {
    throw new KilitDocError(
      'INVALID_FORMAT',
      'Bu HTML dosyası gömülü KilitDoc şifreli yükü (#kilitdoc-payload) içermiyor.',
    );
  }
  if (openMatches.length > 1) {
    throw new KilitDocError(
      'CORRUPTED_CONTAINER',
      'HTML dosyasında birden fazla gömülü KilitDoc yük etiketi bulundu.',
    );
  }

  const payloadStart = openMatch.index + openMatch[0].length;
  const closeRegex = /<\/script\s*>/gi;
  closeRegex.lastIndex = payloadStart;
  const closeMatch = closeRegex.exec(html);
  if (!closeMatch) {
    throw new KilitDocError(
      'CORRUPTED_CONTAINER',
      'Gömülü KilitDoc yük etiketi düzgün kapatılmamış.',
    );
  }

  const rawPayload = html.slice(payloadStart, closeMatch.index);
  const cleanedBase64 = rawPayload.replace(/[\r\n\t ]+/g, '');

  if (
    cleanedBase64.length === 0 ||
    cleanedBase64.length % 4 !== 0 ||
    !STRICT_BASE64_REGEX.test(cleanedBase64)
  ) {
    throw new KilitDocError(
      'CORRUPTED_CONTAINER',
      'Gömülü KilitDoc Base64 yükü geçersiz veya bozulmuş.',
    );
  }

  const decodedBuf = Buffer.from(cleanedBase64, 'base64');
  const extracted = Uint8Array.from(decodedBuf);
  decodedBuf.fill(0);

  validateKdocContainerBytes(extracted);
  return extracted;
}
