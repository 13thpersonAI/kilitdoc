export {
  KilitDocError,
  isKilitDocError,
  type KilitDocErrorCode,
} from './errors.js';

export {
  zeroize,
  withZeroized,
  withZeroizedSync,
  stringToSensitiveBuffer,
  type SensitiveBuffer,
} from './memory.js';

export {
  ALPHABET_PROFILES,
  DEFAULT_ALPHABET_PROFILE,
  KEY_DEFAULT_LENGTH,
  KEY_MAX_LENGTH,
  KEY_MIN_LENGTH,
  calculateEntropyBits,
  generateAccessKey,
  getAlphabetProfile,
  validateKeyLength,
  type AlphabetProfileDefinition,
  type AlphabetProfileId,
  type GeneratedAccessKey,
  type KeyEntropyInfo,
  type KeyGenerationOptions,
} from './keygen.js';

export {
  ARGON2ID_DEFAULT_ITERATIONS,
  ARGON2ID_DEFAULT_MEMORY_KIB,
  ARGON2ID_DEFAULT_PARALLELISM,
  ARGON2ID_DERIVED_KEY_LENGTH,
  ARGON2ID_LIMITS,
  ARGON2ID_SALT_LENGTH,
  DEFAULT_ARGON2ID_PARAMS,
  deriveKeyArgon2id,
  generateSalt,
  validateArgon2idParams,
  type Argon2idParams,
} from './kdf.js';

export {
  AES_256_GCM_ALGORITHM,
  AES_256_KEY_LENGTH,
  AES_GCM_AUTH_TAG_LENGTH,
  AES_GCM_NONCE_LENGTH,
  SHA256_HEX_LENGTH,
  computeSha256,
  computeSha256Hex,
  constantTimeEqual,
  constantTimeSha256HexEqual,
  decryptAes256Gcm,
  encryptAes256Gcm,
  generateNonce,
  type AesGcmEncryptionResult,
} from './cipher.js';

export {
  KDOC_CIPHER_AES_256_GCM,
  KDOC_DEFAULT_FLAGS,
  KDOC_HEADER_SIZE,
  KDOC_KDF_ARGON2ID,
  KDOC_MAGIC_ASCII,
  KDOC_MAGIC_BYTES,
  KDOC_MAX_METADATA_BYTES,
  KDOC_MIN_CONTAINER_SIZE,
  KDOC_VERSION_1,
  encodeKdocHeader,
  openKdoc,
  parseKdocHeader,
  sealKdoc,
  type KdocDocumentMetadata,
  type KdocDocumentMetadataInput,
  type KdocHeader,
  type OpenedKdocResult,
  type SealKdocOptions,
  type SealedKdocResult,
} from './container.js';

export {
  VIEW_ONCE_DEFAULT_TTL_MS,
  ViewOnceKeyManager,
  type ViewOnceKeyManagerOptions,
  type ViewOnceSessionState,
} from './viewOnce.js';

export {
  BLOCKED_EXECUTABLE_EXTENSIONS,
  DOCUMENT_MIME_TYPES,
  KDOC_EXTENSION,
  KDOC_MIME_TYPE,
  MAX_DOCUMENT_SIZE_BYTES,
  MAX_KDOC_CONTAINER_SIZE_BYTES,
  MAX_KDOC_HTML_SIZE_BYTES,
  SUPPORTED_DOCUMENT_EXTENSIONS,
  buildDefaultKdocFileName,
  generateAnonymousKdocFileName,
  getMimeTypeForExtension,
  inspectSelectableFile,
  isExecutableExtension,
  isKdocExtension,
  isKdocHtmlExtension,
  isSupportedDocumentExtension,
  readValidatedDocumentFile,
  readValidatedKdocFile,
  resolveSafeOutputPath,
  sanitizeOutputFileName,
  validateDocumentContent,
  validateDocumentExtension,
  validateFileSize,
  validateKdocExtension,
  validateKdocMagicBytes,
  writeFileAtomic,
  type InspectedFileInfo,
  type SupportedDocumentExtension,
  type ValidatedDocumentFile,
  type ValidatedDocumentMeta,
  type ValidatedKdocFile,
} from './fileHandler.js';

export {
  CANONICAL_OFFLINE_CSP,
  KDOC_HTML_EXTENSION,
  KDOC_HTML_MIME_TYPE,
  KDOC_HTML_PAYLOAD_ELEMENT_ID,
  assertOfflineHtmlSecurity,
  extractKdocFromHtml,
  packageToOfflineHtml,
  type PackageToOfflineHtmlOptions,
} from './htmlPackager.js';
