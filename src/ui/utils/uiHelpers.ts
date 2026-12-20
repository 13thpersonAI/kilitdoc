import type {
  EncryptOutputFormat,
  InspectKdocResult,
  IpcAlphabetProfileId,
  IpcCipherMode,
  IpcSecurityProfile,
  OperationStage,
  SelectFileMode,
} from '../../shared/ipc-types';

export const SUPPORTED_DOCUMENT_EXTENSIONS = [
  '.pdf',
  '.docx',
  '.doc',
  '.txt',
  '.md',
  '.rtf',
  '.csv',
] as const;

export const KDOC_EXTENSION = '.kdoc';
export const KDOC_HTML_EXTENSION = '.kdoc.html';
export const MAX_DOCUMENT_SIZE_BYTES = 100 * 1024 * 1024;
export const MAX_KDOC_HTML_SIZE_BYTES =
  Math.ceil(((MAX_DOCUMENT_SIZE_BYTES + 256 * 1024) * 4) / 3) + 2 * 1024 * 1024;
export const KEY_MIN_LENGTH = 16;
export const KEY_DEFAULT_LENGTH = 20;
export const KEY_MAX_LENGTH = 32;
export const DEFAULT_CLIPBOARD_CLEAR_SECONDS = 30;
export const DEFAULT_ALPHABET_PROFILE: IpcAlphabetProfileId = 'readable-safe';
export const DEFAULT_OUTPUT_FORMAT: EncryptOutputFormat = 'kdoc';
export const DEFAULT_SECURITY_PROFILE: IpcSecurityProfile = 'standard';
export const DEFAULT_CIPHER_MODE: IpcCipherMode = 'aes-256-gcm';
export const DEFAULT_ENABLE_PADDING = true;

export interface UiSecurityProfileOption {
  readonly id: IpcSecurityProfile;
  readonly label: string;
  readonly paramsLabel: string;
  readonly description: string;
  readonly memoryMiB: number;
  readonly iterations: number;
}

export const UI_SECURITY_PROFILES: readonly UiSecurityProfileOption[] =
  Object.freeze([
    {
      id: 'standard',
      label: 'Standart',
      paramsLabel: '64 MiB • 3 tur',
      description: 'Hızlı ve güçlü',
      memoryMiB: 64,
      iterations: 3,
    },
    {
      id: 'high',
      label: 'Yüksek',
      paramsLabel: '128 MiB • 3 tur',
      description: 'Hassas belgeler',
      memoryMiB: 128,
      iterations: 3,
    },
    {
      id: 'paranoid',
      label: 'Paranoid',
      paramsLabel: '256 MiB • 4 tur',
      description: 'Maksimum kaba kuvvet direnci',
      memoryMiB: 256,
      iterations: 4,
    },
  ]);

export interface UiCipherModeOption {
  readonly id: IpcCipherMode;
  readonly label: string;
  readonly subtitle: string;
  readonly description: string;
}

export const UI_CIPHER_MODES: readonly UiCipherModeOption[] = Object.freeze([
  {
    id: 'aes-256-gcm',
    label: 'AES-256-GCM',
    subtitle: 'Standart AEAD',
    description: 'Donanım hızlandırmalı 256-bit kimlik doğrulamalı şifreleme',
  },
  {
    id: 'cascade-aes-chacha',
    label: 'Çift Kaskad',
    subtitle: 'AES-256-GCM + ChaCha20-Poly1305',
    description: 'HKDF-SHA-512 alan ayrıştırmalı iki bağımsız AEAD katmanı',
  },
]);

export interface SelectedKeyfileSummary {
  readonly filePath: string;
  readonly name: string;
  readonly size: number;
}

export type SecurityBadgeTone = 'neutral' | 'primary' | 'success' | 'warning';

export interface SecurityBadgeItem {
  readonly id: string;
  readonly label: string;
  readonly tone: SecurityBadgeTone;
}

export interface UiAlphabetProfile {
  readonly id: IpcAlphabetProfileId;
  readonly name: string;
  readonly shortLabel: string;
  readonly description: string;
  readonly size: number;
  readonly excludesAmbiguous: boolean;
}

export const UI_ALPHABET_PROFILES: readonly UiAlphabetProfile[] = Object.freeze([
  {
    id: 'readable-safe',
    name: 'Okunabilir Güvenli (Önerilen)',
    shortLabel: 'Okunabilir Güvenli · 67 karakter',
    description: '0/O ve 1/l/I gibi karışan karakterleri hariç tutar.',
    size: 67,
    excludesAmbiguous: true,
  },
  {
    id: 'extended-safe',
    name: 'Genişletilmiş Güvenli',
    shortLabel: 'Genişletilmiş · 72 karakter',
    description: 'Tüm harf, rakam ve yaygın güvenli sembolleri içerir.',
    size: 72,
    excludesAmbiguous: false,
  },
  {
    id: 'alphanumeric',
    name: 'Alfanümerik',
    shortLabel: 'Alfanümerik · 62 karakter',
    description: 'Yalnızca büyük/küçük harfler ve rakamlardan oluşur.',
    size: 62,
    excludesAmbiguous: false,
  },
  {
    id: 'full-symbol',
    name: 'Tam Sembol Kümesi',
    shortLabel: 'Tam Sembol · 78 karakter',
    description: 'En yüksek karakter başına entropi için tüm semboller.',
    size: 78,
    excludesAmbiguous: false,
  },
]);

export interface SelectedFileSummary {
  readonly filePath: string;
  readonly name: string;
  readonly size: number;
  readonly ext: string;
  readonly mimeType: string;
}

export type FileValidationResult =
  | {
      readonly valid: true;
      readonly ext: string;
    }
  | {
      readonly valid: false;
      readonly code: 'UNSUPPORTED_FILE_TYPE' | 'EMPTY_FILE' | 'FILE_TOO_LARGE';
      readonly message: string;
    };

export interface MappedUserError {
  readonly code: string;
  readonly title: string;
  readonly message: string;
  readonly recoverable: boolean;
}

export interface EntropyStrengthInfo {
  readonly label: string;
  readonly tier: 'strong' | 'very-strong' | 'maximum';
}

export interface ProgressStageInfo {
  readonly stage: OperationStage;
  readonly label: string;
  readonly detail: string;
}

const PROFILE_SIZE_MAP: Readonly<Record<IpcAlphabetProfileId, number>> = {
  'readable-safe': 67,
  alphanumeric: 62,
  'extended-safe': 72,
  'full-symbol': 78,
};

const SUPPORTED_DOC_EXT_SET: ReadonlySet<string> = new Set<string>(
  SUPPORTED_DOCUMENT_EXTENSIONS,
);

/**
 * UI önizlemesi için salt matematiksel Shannon entropisi (L * log2(N)) hesaplar.
 * Hiçbir kriptografik anahtar veya rastgelelik üretmez.
 */
export function calculateEntropyBits(
  length: number,
  profile: IpcAlphabetProfileId,
): number {
  if (!Number.isFinite(length) || length <= 0) {
    return 0;
  }
  const alphabetSize = PROFILE_SIZE_MAP[profile];
  const bits = length * Math.log2(alphabetSize);
  return Math.round(bits * 100) / 100;
}

/**
 * Entropi bit değerini kullanıcı dostu Türkçe güvenlik düzeyi etiketine çevirir.
 */
export function getEntropyStrengthLabel(bits: number): EntropyStrengthInfo {
  if (bits >= 140) {
    return { label: 'Üst Düzey', tier: 'maximum' };
  }
  if (bits >= 115) {
    return { label: 'Çok Güçlü', tier: 'very-strong' };
  }
  return { label: 'Güçlü', tier: 'strong' };
}

/**
 * Ham anahtarı görsel okunabilirlik için 4'lü bloklara ayırır.
 */
export function splitKeyIntoBlocks(rawKey: string, blockSize = 4): string[] {
  if (!rawKey) {
    return [];
  }
  const safeBlockSize =
    Number.isInteger(blockSize) && blockSize > 0 ? blockSize : 4;
  const blocks: string[] = [];
  for (let index = 0; index < rawKey.length; index += safeBlockSize) {
    blocks.push(rawKey.slice(index, index + safeBlockSize));
  }
  return blocks;
}

/**
 * Ham anahtarı görsel 4'lü blok metni olarak biçimlendirir (ör. `Ab3! - Xk9@ - ...`).
 */
export function formatKeyWithBlocks(
  rawKey: string,
  blockSize = 4,
  separator = ' - ',
): string {
  return splitKeyIntoBlocks(rawKey, blockSize).join(separator);
}

const GROUPED_HYPHEN_KEY_PATTERN =
  /^[^\s-]{4}(?:-[^\s-]{4}){3,7}(?:-[^\s-]{1,4})?$/;

/**
 * Yapıştırılan veya girilen anahtarı güvenli biçimde temizler.
 * - Satır sonu/sekme ve dış boşluklar her zaman kaldırılır.
 * - `stripFormattingSeparators` etkinse: 4'lü blok ayraçları (` - `, ` – `, ` — `, boşluklar ve
 *   düzenli `XXXX-XXXX-XXXX-XXXX` gruplama tireleri) kaldırılır; ancak ham anahtarın
 *   kendi parçası olan tekil `-` karakterleri korunur.
 */
export function sanitizePastedKey(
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

/**
 * Dosya adından küçük harfli uzantıyı döndürür (ör. `.pdf`, `.kdoc`, `.kdoc.html`).
 */
export function getFileExtension(fileName: string): string {
  const normalized = fileName.trim();
  const lower = normalized.toLowerCase();
  if (
    lower.endsWith(KDOC_HTML_EXTENSION) &&
    normalized.length > KDOC_HTML_EXTENSION.length
  ) {
    return KDOC_HTML_EXTENSION;
  }
  const lastDot = normalized.lastIndexOf('.');
  if (lastDot <= 0 || lastDot === normalized.length - 1) {
    return '';
  }
  return normalized.slice(lastDot).toLowerCase();
}

/**
 * Seçilen veya sürüklenen dosyanın uzantı ve boyut kurallarını UI tarafında anında doğrular.
 * Nihai doğrulama yine Electron ana sürecinde yapılır.
 */
export function validateSelectedFile(
  file: { readonly name: string; readonly size?: number },
  mode: SelectFileMode,
): FileValidationResult {
  const ext = getFileExtension(file.name);

  if (mode === 'encrypt') {
    if (!SUPPORTED_DOC_EXT_SET.has(ext)) {
      return {
        valid: false,
        code: 'UNSUPPORTED_FILE_TYPE',
        message:
          'Bu dosya türü desteklenmiyor. Lütfen .pdf, .docx, .doc, .txt, .md, .rtf veya .csv formatında bir belge seçin.',
      };
    }
  } else if (ext !== KDOC_EXTENSION && ext !== KDOC_HTML_EXTENSION) {
    return {
      valid: false,
      code: 'UNSUPPORTED_FILE_TYPE',
      message:
        'Seçilen dosya geçerli bir KilitDoc (.kdoc veya .kdoc.html) paketi değil. Lütfen geçerli şifreli paketi seçin.',
    };
  }

  if (typeof file.size === 'number') {
    if (file.size <= 0) {
      return {
        valid: false,
        code: 'EMPTY_FILE',
        message:
          'Seçilen dosya boş (0 bayt). Lütfen geçerli içerik barındıran bir dosya seçin.',
      };
    }

    const maxSize =
      mode === 'decrypt' && ext === KDOC_HTML_EXTENSION
        ? MAX_KDOC_HTML_SIZE_BYTES
        : MAX_DOCUMENT_SIZE_BYTES;
    if (file.size > maxSize) {
      return {
        valid: false,
        code: 'FILE_TOO_LARGE',
        message:
          'Seçilen dosya izin verilen maksimum boyutu (100 MB) aşıyor. Daha küçük bir belge seçin.',
      };
    }
  }

  return { valid: true, ext };
}

/**
 * Bayt değerini Türkçe kullanıcı dostu metne çevirir (`tabular-nums` uyumlu).
 */
export function formatBytes(bytes: number): string {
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

/**
 * SHA-256 hex özetini kısa, okunabilir parmak izine dönüştürür.
 */
export function formatFingerprintShort(sha256: string): string {
  const cleaned = sha256.trim().toLowerCase();
  if (cleaned.length < 16) {
    return cleaned;
  }
  return `${cleaned.slice(0, 4)} ${cleaned.slice(4, 8)} … ${cleaned.slice(-8, -4)} ${cleaned.slice(-4)}`;
}

const ERROR_CODE_REGEX = /\[([A-Z0-9_]+)\]/;

/**
 * IPC veya çekirdek hata mesajından `[ERROR_CODE]` önekini güvenle çıkarır.
 */
export function extractErrorCode(error: unknown): string | null {
  if (typeof error === 'string') {
    const match = ERROR_CODE_REGEX.exec(error);
    return match?.[1] ?? null;
  }
  if (error instanceof Error) {
    const match = ERROR_CODE_REGEX.exec(error.message);
    return match?.[1] ?? null;
  }
  if (
    typeof error === 'object' &&
    error !== null &&
    'code' in error &&
    typeof (error as { code: unknown }).code === 'string'
  ) {
    return (error as { code: string }).code;
  }
  return null;
}

/**
 * KilitDoc hata kodlarını teknik yığın izi veya kriptografik oracle ayrıntısı sızdırmadan
 * sakin, anlaşılır ve eyleme dönük Türkçe mesajlara eşler.
 */
export function mapErrorToUserMessage(
  error: unknown,
  context: SelectFileMode | 'general' = 'general',
): MappedUserError {
  const code = extractErrorCode(error) ?? 'UNKNOWN_ERROR';

  switch (code) {
    case 'KEYFILE_REQUIRED':
      return {
        code,
        title: '2. Faktör Anahtar Dosyası (Keyfile) Gerekli',
        message:
          'Bu belge 2. Faktör Anahtar Dosyası (Keyfile) ile korunuyor. Devam etmek için lütfen ilgili anahtar dosyasını seçin.',
        recoverable: true,
      };
    case 'AUTH_FAILED':
    case 'CORRUPTED_CONTAINER':
    case 'INTEGRITY_MISMATCH':
      return {
        code,
        title: 'Belge açılamadı',
        message:
          'Anahtar hatalı olabilir veya dosya aktarım sırasında bozulmuş/değiştirilmiş olabilir. Lütfen tek seferlik anahtarı kontrol edip tekrar deneyin.',
        recoverable: true,
      };
    case 'INVALID_FORMAT':
      return {
        code,
        title: 'Geçersiz .kdoc paketi',
        message:
          'Seçilen dosya geçerli bir KilitDoc (.kdoc) paketi değil. Lütfen doğru şifreli paketi seçtiğinizden emin olun.',
        recoverable: true,
      };
    case 'UNSUPPORTED_VERSION':
    case 'UNSUPPORTED_ALGORITHM':
    case 'INVALID_KDF_PARAMS':
      return {
        code,
        title: 'Uyumsuz kapsayıcı biçimi',
        message:
          'Bu .kdoc paketi desteklenmeyen bir sürüm veya geçersiz güvenlik parametreleri içeriyor. Dosya bozulmuş olabilir.',
        recoverable: true,
      };
    case 'UNSUPPORTED_FILE_TYPE':
      return {
        code,
        title: 'Desteklenmeyen dosya türü',
        message:
          context === 'decrypt'
            ? 'Seçilen dosya geçerli bir KilitDoc (.kdoc) paketi değil. Lütfen .kdoc uzantılı dosya seçin.'
            : 'Bu dosya türü desteklenmiyor. Lütfen .pdf, .docx, .doc, .txt, .md, .rtf veya .csv formatında bir belge seçin.',
        recoverable: true,
      };
    case 'FILE_TOO_LARGE':
      return {
        code,
        title: 'Dosya boyut sınırı aşıldı',
        message:
          'Seçilen dosya izin verilen maksimum boyutu (100 MB) aşıyor. Daha küçük bir belge seçin.',
        recoverable: true,
      };
    case 'EMPTY_FILE':
      return {
        code,
        title: 'Boş dosya seçildi',
        message:
          'Seçilen dosya boş (0 bayt). Lütfen geçerli içerik barındıran bir belge seçin.',
        recoverable: true,
      };
    case 'INVALID_KEY_POLICY':
      return {
        code,
        title: 'Anahtar uzunluğu geçersiz',
        message:
          context === 'decrypt'
            ? 'Lütfen en az 16 karakter uzunluğunda geçerli tek seferlik erişim anahtarını girin.'
            : 'Anahtar uzunluğu 16 ile 32 karakter arasında olmalıdır.',
        recoverable: true,
      };
    case 'KEY_ALREADY_CONSUMED':
    case 'KEY_SESSION_NOT_FOUND':
      return {
        code,
        title: 'Tek seferlik anahtar oturumu sonlandı',
        message:
          'Bu anahtar güvenlik gereği bellekten silinmiş veya süresi dolmuş. Gerekirse belgeyi yeniden şifreleyebilirsiniz.',
        recoverable: false,
      };
    case 'INVALID_FILE_PATH':
      return {
        code,
        title: 'Dosya konumu okunamadı',
        message:
          'Seçilen dosya konumu geçersiz veya erişilemiyor. Lütfen dosyayı tekrar seçin.',
        recoverable: true,
      };
    case 'FILE_IO_ERROR':
      return {
        code,
        title: 'Dosya okuma veya yazma hatası',
        message:
          'Dosya okunamadı veya hedef klasöre yazılamadı. Klasör yazma izinlerini ve disk alanını kontrol edip tekrar deneyin.',
        recoverable: true,
      };
    case 'UNAUTHORIZED_IPC':
    case 'INVALID_IPC_PAYLOAD':
      return {
        code,
        title: 'İşlem isteği doğrulanamadı',
        message:
          'İşlem isteği güvenlik doğrulamasından geçemedi. Lütfen formu kontrol edip tekrar deneyin.',
        recoverable: true,
      };
    default:
      return {
        code: 'UNKNOWN_ERROR',
        title: 'İşlem tamamlanamadı',
        message:
          context === 'decrypt'
            ? 'Belge çözülemedi. Lütfen .kdoc dosyasını ve tek seferlik anahtarı kontrol edip tekrar deneyin.'
            : 'İşlem sırasında beklenmeyen bir durum oluştu. Lütfen tekrar deneyin.',
        recoverable: true,
      };
  }
}

/**
 * İlerleme aşamaları için deterministik Türkçe etiket ve açıklamalar döndürür.
 */
export function getProgressStageInfo(
  stage: OperationStage,
  mode: SelectFileMode,
): ProgressStageInfo {
  switch (stage) {
    case 'reading':
      return {
        stage,
        label: mode === 'encrypt' ? 'Belge okunuyor' : 'Kapsayıcı okunuyor',
        detail:
          mode === 'encrypt'
            ? 'Belge yerel bellekten doğrulanarak okunuyor…'
            : '.kdoc başlık ve kapsayıcı yapısı doğrulanıyor…',
      };
    case 'deriving-key':
      return {
        stage,
        label: 'Güvenli anahtar türetiliyor',
        detail: 'Argon2id ile kaba kuvvet korumalı anahtar türetiliyor…',
      };
    case 'encrypting':
      return {
        stage,
        label: 'Belge şifreleniyor',
        detail: 'Belge ve üst veriler kimlik doğrulamalı şifreleme ile mühürleniyor…',
      };
    case 'decrypting':
      return {
        stage,
        label: 'Bütünlük doğrulanıyor ve çözülüyor',
        detail: 'AEAD doğrulama etiketi ve SHA-256 bütünlüğü kontrol ediliyor…',
      };
    case 'writing':
      return {
        stage,
        label: 'Atomik olarak kaydediliyor',
        detail:
          mode === 'encrypt'
            ? 'Şifreli .kdoc paketi güvenli biçimde diske yazılıyor…'
            : 'Orijinal belge eksiksiz biçimde hedef klasöre kaydediliyor…',
      };
    case 'done':
      return {
        stage,
        label: mode === 'encrypt' ? 'Şifreleme tamamlandı' : 'Belge güvenle çözüldü',
        detail:
          mode === 'encrypt'
            ? 'Tek seferlik anahtarınız hazırlanıyor…'
            : 'Tüm doğrulamalar başarıyla geçti.',
      };
  }
}

/**
 * Argon2id güvenlik profilini kısa, yüksek okunabilirlikli rozet metnine dönüştürür.
 */
export function getSecurityProfileBadgeLabel(
  profile: IpcSecurityProfile | 'custom',
  memoryKiB?: number,
): string {
  switch (profile) {
    case 'standard':
      return '64 MiB Argon2id';
    case 'high':
      return '128 MiB Argon2id';
    case 'paranoid':
      return '256 MiB Argon2id';
    case 'custom':
      if (typeof memoryKiB === 'number' && Number.isFinite(memoryKiB) && memoryKiB > 0) {
        const mib = Math.max(1, Math.round(memoryKiB / 1024));
        return `${mib} MiB Argon2id`;
      }
      return 'Özel Argon2id';
  }
}

/**
 * Şifreleme motorunu kısa Türkçe rozet metnine dönüştürür.
 */
export function getCipherModeBadgeLabel(cipherMode: IpcCipherMode): string {
  return cipherMode === 'cascade-aes-chacha' ? 'Çift Kaskad' : 'AES-256-GCM';
}

/**
 * `inspectKdoc` çıktısını DecryptView dosya kartı için tutarlı güvenlik rozetlerine dönüştürür.
 */
export function formatKdocInspectionBadges(
  info: InspectKdocResult,
): readonly SecurityBadgeItem[] {
  const badges: SecurityBadgeItem[] = [
    {
      id: 'version',
      label: info.version === 2 ? 'v2' : 'v1',
      tone: info.version === 2 ? 'primary' : 'neutral',
    },
    {
      id: 'cipher',
      label: getCipherModeBadgeLabel(info.cipherMode),
      tone: info.cipherMode === 'cascade-aes-chacha' ? 'primary' : 'neutral',
    },
    {
      id: 'kdf',
      label: getSecurityProfileBadgeLabel(info.securityProfile, info.memoryKiB),
      tone: info.securityProfile === 'paranoid' ? 'primary' : 'neutral',
    },
  ];

  if (info.isPadded) {
    badges.push({
      id: 'padme',
      label: 'PADME Dolgulu',
      tone: 'success',
    });
  }

  if (info.requiresKeyfile) {
    badges.push({
      id: 'keyfile',
      label: 'Keyfile Gerekli',
      tone: 'warning',
    });
  }

  return badges;
}

/**
 * Tamamlanan şifreleme özet kartı için etkin v2.0 kalkan rozetlerini üretir.
 */
export function formatEncryptionShieldBadges(summary: {
  readonly securityProfile: IpcSecurityProfile;
  readonly cipherMode: IpcCipherMode;
  readonly isPadded: boolean;
  readonly usedKeyfile: boolean;
}): readonly SecurityBadgeItem[] {
  const badges: SecurityBadgeItem[] = [
    {
      id: 'cipher',
      label: getCipherModeBadgeLabel(summary.cipherMode),
      tone: summary.cipherMode === 'cascade-aes-chacha' ? 'primary' : 'neutral',
    },
    {
      id: 'kdf',
      label: getSecurityProfileBadgeLabel(summary.securityProfile),
      tone: summary.securityProfile === 'paranoid' ? 'primary' : 'neutral',
    },
  ];

  if (summary.isPadded) {
    badges.push({
      id: 'padme',
      label: 'PADME',
      tone: 'success',
    });
  }

  if (summary.usedKeyfile) {
    badges.push({
      id: 'keyfile',
      label: 'Keyfile 2FA',
      tone: 'warning',
    });
  }

  return badges;
}

/**
 * İlerleme bildirimlerini aktif işleme eşlemek için CSPRNG tabanlı kısa işlem kimliği üretir.
 */
export function createOperationId(): string {
  const bytes = new Uint8Array(8);
  globalThis.crypto.getRandomValues(bytes);
  return Array.from(bytes, (value) => value.toString(16).padStart(2, '0')).join(
    '',
  );
}
