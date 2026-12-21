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
  ARGON2ID_PROFILES,
  ARGON2ID_SALT_LENGTH,
  DEFAULT_ARGON2ID_PARAMS,
  KEYFILE_DEFAULT_BYTE_LENGTH,
  KEYFILE_MAX_GEN_BYTE_LENGTH,
  KEYFILE_MIN_GEN_BYTE_LENGTH,
  combinePasswordWithKeyfile,
  deriveKeyArgon2id,
  deriveSubkeysHkdfSha512,
  generateKeyfileBytes,
  generateSalt,
  resolveSecurityProfileFromParams,
  validateArgon2idParams,
  type Argon2idParams,
  type SecurityProfile,
} from './kdf.js';

export {
  PADME_MIN_FLOOR,
  computePadmePaddedLength,
  padPayloadBytes,
  unpadPayloadBytes,
} from './padding.js';

export {
  AES_256_GCM_ALGORITHM,
  AES_256_KEY_LENGTH,
  AES_GCM_AUTH_TAG_LENGTH,
  AES_GCM_NONCE_LENGTH,
  CHACHA20_AUTH_TAG_LENGTH,
  CHACHA20_KEY_LENGTH,
  CHACHA20_NONCE_LENGTH,
  CHACHA20_POLY1305_ALGORITHM,
  SHA256_HEX_LENGTH,
  computeSha256,
  computeSha256Hex,
  constantTimeEqual,
  constantTimeSha256HexEqual,
  decryptAes256Gcm,
  decryptCascadeAesChaCha,
  encryptAes256Gcm,
  encryptCascadeAesChaCha,
  generateNonce,
  type AesGcmEncryptionResult,
  type CascadeEncryptionResult,
} from './cipher.js';

export {
  KDOC_CIPHER_AES_256_GCM,
  KDOC_CIPHER_CASCADE_AES_CHACHA,
  KDOC_CIPHER_CASCADE_AES_XCHACHA,
  KDOC_CIPHER_XCHACHA20_POLY1305,
  KDOC_DEFAULT_FLAGS,
  KDOC_FLAG_COMMITTED,
  KDOC_FLAG_KEYFILE,
  KDOC_FLAG_PADDED,
  KDOC_FLAG_STREAMING,
  KDOC_HEADER_SIZE,
  KDOC_KDF_ARGON2ID,
  KDOC_MAGIC_ASCII,
  KDOC_MAGIC_BYTES,
  KDOC_MAX_METADATA_BYTES,
  KDOC_MIN_CONTAINER_SIZE,
  KDOC_VERSION_1,
  KDOC_VERSION_2,
  KDOC_VERSION_3,
  encodeKdocHeader,
  inspectKdocContainer,
  openKdoc,
  parseKdocHeader,
  sealKdoc,
  type KdocCipherMode,
  type KdocContainerInspection,
  type KdocDocumentMetadata,
  type KdocDocumentMetadataInput,
  type KdocHeader,
  type OpenKdocOptions,
  type OpenedKdocResult,
  type SealKdocOptions,
  type SealedKdocResult,
} from './container.js';

export {
  XCHACHA20_AUTH_TAG_LENGTH,
  XCHACHA20_KEY_LENGTH,
  XCHACHA20_NONCE_LENGTH,
  decryptXChaCha20Poly1305,
  encryptXChaCha20Poly1305,
  generateXChaChaNonce,
  hchacha20,
} from './xchacha20poly1305.js';

export {
  CONTAINER_SEAL_MAC_LENGTH,
  KEY_COMMITMENT_LENGTH,
  computeContainerSealMac,
  computeKeyCommitment,
  verifyContainerSealMac,
  verifyKeyCommitment,
} from './keyCommitment.js';

export {
  STREAM_CHUNK_SIZE,
  decryptStreamChunks,
  encryptStreamChunks,
  type StreamCipherMode,
} from './streamCipher.js';

export {
  decapsulateHybridPq,
  encapsulateHybridPq,
  generateHybridPqKeyPair,
  generateHybridSigningKeyPair,
  openKdocForRecipient,
  sealKdocForRecipient,
  signKdocContainer,
  verifyKdocSignature,
  type HybridPqKeyPair,
  type HybridPqPrivateKey,
  type HybridPqPublicKey,
  type HybridSigningKeyPair,
  type HybridSigningPrivateKey,
  type HybridSigningPublicKey,
} from './postQuantum.js';

export { combineSharesShamir, splitSecretShamir } from './shamir.js';

export {
  secureEraseFile,
  type SecureEraseOptions,
  type SecureEraseResult,
} from './shredder.js';

export {
  runCryptoSelfTest,
  type CryptoSelfTestCheck,
  type CryptoSelfTestReport,
} from './selfTest.js';

export { generateQrMatrix, type QrMatrixResult } from './qrMatrix.js';

export {
  VIEW_ONCE_DEFAULT_TTL_MS,
  VIEW_ONCE_MAX_ACTIVE_SESSIONS,
  ViewOnceKeyManager,
  type ViewOnceKeyManagerOptions,
  type ViewOnceSessionState,
} from './viewOnce.js';

export {
  BLOCKED_EXECUTABLE_EXTENSIONS,
  DANGEROUS_DECRYPT_OUTPUT_EXTENSIONS,
  DOCUMENT_MIME_TYPES,
  KDOC_EXTENSION,
  KDOC_MIME_TYPE,
  MAX_DOCUMENT_SIZE_BYTES,
  MAX_KDOC_CONTAINER_SIZE_BYTES,
  MAX_KDOC_HTML_SIZE_BYTES,
  MAX_KEYFILE_SIZE_BYTES,
  SUPPORTED_DOCUMENT_EXTENSIONS,
  assertLocalSafeFilePath,
  buildDefaultKdocFileName,
  generateAnonymousKdocFileName,
  getMimeTypeForExtension,
  inspectSelectableFile,
  isExecutableExtension,
  isKdocExtension,
  isKdocHtmlExtension,
  isSupportedDocumentExtension,
  readKeyfileBytes,
  readValidatedDocumentFile,
  readValidatedKdocFile,
  resolveSafeOutputPath,
  sanitizeDecryptedFileName,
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
