import crypto from 'node:crypto';
import {
  openKdoc,
  sealKdoc,
  type KdocDocumentMetadataInput,
  type OpenedKdocResult,
  type SealKdocOptions,
  type SealedKdocResult,
} from './container.js';
import { KilitDocError } from './errors.js';
import { deriveSubkeysHkdfSha512 } from './kdf.js';
import { zeroize } from './memory.js';

const HYBRID_KEM_MAGIC = Buffer.from('KPQ3', 'ascii');
const HYBRID_KEM_VERSION = 1;
const HYBRID_KEM_INFO = 'kilitdoc-v3-hybrid-x25519-mlkem1024';
const HYBRID_SIG_MAGIC = Buffer.from('KSG3', 'ascii');
const HYBRID_SIG_VERSION = 1;
const HYBRID_SIG_DOMAIN = Buffer.from('KILITDOC-V3-HYBRID-SIG\0', 'ascii');
const HYBRID_PKG_MAGIC = Buffer.from('KPK3', 'ascii');

export interface HybridPqPublicKey {
  readonly x25519Spki: Buffer;
  readonly mlkem1024Spki: Buffer;
}

export interface HybridPqPrivateKey {
  readonly x25519Pkcs8: Buffer;
  readonly mlkem1024Pkcs8: Buffer;
}

export interface HybridPqKeyPair {
  readonly publicKey: HybridPqPublicKey;
  readonly privateKey: HybridPqPrivateKey;
}

export interface HybridSigningPublicKey {
  readonly ed25519Spki: Buffer;
  readonly mldsa65Spki: Buffer;
}

export interface HybridSigningPrivateKey {
  readonly ed25519Pkcs8: Buffer;
  readonly mldsa65Pkcs8: Buffer;
}

export interface HybridSigningKeyPair {
  readonly publicKey: HybridSigningPublicKey;
  readonly privateKey: HybridSigningPrivateKey;
}

function combineHybridSecrets(
  x25519Secret: Buffer,
  mlkemSecret: Buffer,
  ephX25519Pub: Buffer,
  mlkemCiphertext: Buffer,
  recipientX25519Pub: Buffer,
  recipientMlkemPub: Buffer,
): Buffer {
  const ikm = Buffer.concat([x25519Secret, mlkemSecret]);
  const transcriptSalt = crypto
    .createHash('sha256')
    .update(ephX25519Pub)
    .update(mlkemCiphertext)
    .update(recipientX25519Pub)
    .update(recipientMlkemPub)
    .digest();
  try {
    return deriveSubkeysHkdfSha512(ikm, transcriptSalt, HYBRID_KEM_INFO, 32);
  } finally {
    zeroize(ikm, transcriptSalt);
  }
}

/**
 * Hibrit Kuantum-Sonrası Anahtar Çifti Üretimi:
 * - Klasik: `X25519` (RFC 7748)
 * - Kuantum-Sonrası: `ML-KEM-1024` (NIST FIPS 203 Seviye 5)
 */
export function generateHybridPqKeyPair(): HybridPqKeyPair {
  const x25519 = crypto.generateKeyPairSync('x25519');
  const mlkem = crypto.generateKeyPairSync('ml-kem-1024');
  return {
    publicKey: {
      x25519Spki: x25519.publicKey.export({ type: 'spki', format: 'der' }),
      mlkem1024Spki: mlkem.publicKey.export({ type: 'spki', format: 'der' }),
    },
    privateKey: {
      x25519Pkcs8: x25519.privateKey.export({ type: 'pkcs8', format: 'der' }),
      mlkem1024Pkcs8: mlkem.privateKey.export({ type: 'pkcs8', format: 'der' }),
    },
  };
}

/**
 * Transkript-bağlı (X-Wing / IETF hybrid combiner) `X25519 + ML-KEM-1024` kapsülleme.
 * Klasik veya kuantum saldırganlardan herhangi biri tek başına ortak sırrı çözemez.
 */
export function encapsulateHybridPq(recipientPublicKey: HybridPqPublicKey): {
  readonly envelope: Buffer;
  readonly sharedSecret: Buffer;
} {
  let x25519Secret: Buffer | null = null;
  let mlkemSecret: Buffer | null = null;

  try {
    const recipientX25519 = crypto.createPublicKey({
      key: recipientPublicKey.x25519Spki,
      format: 'der',
      type: 'spki',
    });
    const recipientMlkem = crypto.createPublicKey({
      key: recipientPublicKey.mlkem1024Spki,
      format: 'der',
      type: 'spki',
    });

    const eph = crypto.generateKeyPairSync('x25519');
    const ephX25519PubDer = eph.publicKey.export({ type: 'spki', format: 'der' });

    x25519Secret = crypto.diffieHellman({
      privateKey: eph.privateKey,
      publicKey: recipientX25519,
    });

    const kem = crypto.encapsulate(recipientMlkem);
    mlkemSecret = kem.sharedKey;

    const sharedSecret = combineHybridSecrets(
      x25519Secret,
      mlkemSecret,
      ephX25519PubDer,
      kem.ciphertext,
      recipientPublicKey.x25519Spki,
      recipientPublicKey.mlkem1024Spki,
    );

    const envelope = Buffer.alloc(
      4 + 1 + 2 + ephX25519PubDer.byteLength + 4 + kem.ciphertext.byteLength,
    );
    let offset = 0;
    envelope.set(HYBRID_KEM_MAGIC, offset);
    offset += 4;
    envelope.writeUInt8(HYBRID_KEM_VERSION, offset);
    offset += 1;
    envelope.writeUInt16BE(ephX25519PubDer.byteLength, offset);
    offset += 2;
    envelope.set(ephX25519PubDer, offset);
    offset += ephX25519PubDer.byteLength;
    envelope.writeUInt32BE(kem.ciphertext.byteLength, offset);
    offset += 4;
    envelope.set(kem.ciphertext, offset);

    return { envelope, sharedSecret };
  } catch {
    throw new KilitDocError(
      'INVALID_FORMAT',
      'Hibrit kuantum-sonrası anahtar kapsülleme başarısız oldu.',
    );
  } finally {
    zeroize(x25519Secret, mlkemSecret);
  }
}

/**
 * `X25519 + ML-KEM-1024` hibrit zarfından transkript-bağlı 32 bayt ortak sırrı çözer.
 */
export function decapsulateHybridPq(
  recipientPrivateKey: HybridPqPrivateKey,
  envelope: Buffer | Uint8Array,
): Buffer {
  const view = Buffer.isBuffer(envelope)
    ? envelope
    : Buffer.from(envelope.buffer, envelope.byteOffset, envelope.byteLength);

  if (view.byteLength < 11 || !view.subarray(0, 4).equals(HYBRID_KEM_MAGIC)) {
    throw new KilitDocError(
      'INVALID_FORMAT',
      'Geçersiz hibrit kuantum-sonrası zarf başlığı (KPQ3).',
    );
  }

  let x25519Secret: Buffer | null = null;
  let mlkemSecret: Buffer | null = null;

  try {
    const version = view.readUInt8(4);
    if (version !== HYBRID_KEM_VERSION) {
      throw new KilitDocError(
        'UNSUPPORTED_VERSION',
        'Desteklenmeyen KPQ3 zarf sürümü.',
      );
    }

    let offset = 5;
    const ephLen = view.readUInt16BE(offset);
    offset += 2;
    if (ephLen === 0 || offset + ephLen + 4 > view.byteLength) {
      throw new KilitDocError('CORRUPTED_CONTAINER', 'KPQ3 X25519 alanı bozuk.');
    }
    const ephX25519PubDer = view.subarray(offset, offset + ephLen);
    offset += ephLen;

    const kemCtLen = view.readUInt32BE(offset);
    offset += 4;
    if (kemCtLen === 0 || offset + kemCtLen !== view.byteLength) {
      throw new KilitDocError('CORRUPTED_CONTAINER', 'KPQ3 ML-KEM alanı bozuk.');
    }
    const kemCiphertext = view.subarray(offset, offset + kemCtLen);

    const privX25519 = crypto.createPrivateKey({
      key: recipientPrivateKey.x25519Pkcs8,
      format: 'der',
      type: 'pkcs8',
    });
    const privMlkem = crypto.createPrivateKey({
      key: recipientPrivateKey.mlkem1024Pkcs8,
      format: 'der',
      type: 'pkcs8',
    });

    const pubX25519Der = crypto
      .createPublicKey(privX25519)
      .export({ type: 'spki', format: 'der' });
    const pubMlkemDer = crypto
      .createPublicKey(privMlkem)
      .export({ type: 'spki', format: 'der' });

    const ephPubObj = crypto.createPublicKey({
      key: ephX25519PubDer,
      format: 'der',
      type: 'spki',
    });

    x25519Secret = crypto.diffieHellman({
      privateKey: privX25519,
      publicKey: ephPubObj,
    });
    mlkemSecret = crypto.decapsulate(privMlkem, kemCiphertext);

    return combineHybridSecrets(
      x25519Secret,
      mlkemSecret,
      ephX25519PubDer,
      kemCiphertext,
      pubX25519Der,
      pubMlkemDer,
    );
  } catch (err: unknown) {
    if (err instanceof KilitDocError) {
      throw err;
    }
    throw new KilitDocError(
      'AUTH_FAILED',
      'Hibrit kuantum-sonrası zarf çözülemedi.',
    );
  } finally {
    zeroize(x25519Secret, mlkemSecret);
  }
}

/**
 * Alıcının `X25519 + ML-KEM-1024` açık anahtarına doğrudan `.kdoc` v3 (`CMT-4` + `STREAM` +
 * `Cascade AES-XChaCha` + `PADME`) paketi mühürler. İsteğe bağlı parola 2FA olarak bağlanabilir.
 */
export async function sealKdocForRecipient(
  plaintextBytes: Buffer | Uint8Array,
  metadataInput: KdocDocumentMetadataInput,
  recipientPublicKey: HybridPqPublicKey,
  options: {
    readonly passphrase?: Buffer | Uint8Array;
    readonly sealOptions?: Omit<SealKdocOptions, 'cipherMode' | 'useStreamingV3'>;
  } = {},
): Promise<{ readonly packageBytes: Buffer; readonly sealed: SealedKdocResult }> {
  const { envelope, sharedSecret } = encapsulateHybridPq(recipientPublicKey);
  try {
    const sealed = await sealKdoc(plaintextBytes, metadataInput, sharedSecret, {
      cipherMode: 'cascade-aes-xchacha',
      enablePadding: true,
      useStreamingV3: true,
      ...(options.sealOptions ?? {}),
      ...(options.passphrase !== undefined
        ? { keyfileBytes: options.passphrase }
        : {}),
    });

    const packageBytes = Buffer.alloc(
      4 + 4 + envelope.byteLength + sealed.container.byteLength,
    );
    packageBytes.set(HYBRID_PKG_MAGIC, 0);
    packageBytes.writeUInt32BE(envelope.byteLength, 4);
    packageBytes.set(envelope, 8);
    packageBytes.set(sealed.container, 8 + envelope.byteLength);

    return { packageBytes, sealed };
  } finally {
    zeroize(sharedSecret);
  }
}

/**
 * `sealKdocForRecipient` ile mühürlenen `KPK3` kuantum-sonrası paketini alıcının gizli
 * `X25519 + ML-KEM-1024` anahtarıyla açar.
 */
export async function openKdocForRecipient(
  packageBytes: Buffer | Uint8Array,
  recipientPrivateKey: HybridPqPrivateKey,
  options: { readonly passphrase?: Buffer | Uint8Array } = {},
): Promise<OpenedKdocResult> {
  const view = Buffer.isBuffer(packageBytes)
    ? packageBytes
    : Buffer.from(
        packageBytes.buffer,
        packageBytes.byteOffset,
        packageBytes.byteLength,
      );

  if (view.byteLength < 12 || !view.subarray(0, 4).equals(HYBRID_PKG_MAGIC)) {
    throw new KilitDocError(
      'INVALID_FORMAT',
      'Geçersiz kuantum-sonrası belge paketi başlığı (KPK3).',
    );
  }

  const envelopeLen = view.readUInt32BE(4);
  if (envelopeLen === 0 || 8 + envelopeLen >= view.byteLength) {
    throw new KilitDocError(
      'CORRUPTED_CONTAINER',
      'KPK3 hibrit zarf uzunluğu geçersiz.',
    );
  }

  const envelope = view.subarray(8, 8 + envelopeLen);
  const kdocContainer = view.subarray(8 + envelopeLen);
  const sharedSecret = decapsulateHybridPq(recipientPrivateKey, envelope);

  try {
    return await openKdoc(
      kdocContainer,
      sharedSecret,
      options.passphrase !== undefined
        ? { keyfileBytes: options.passphrase }
        : {},
    );
  } finally {
    zeroize(sharedSecret);
  }
}

function buildSigningDigest(containerBytes: Buffer | Uint8Array): Buffer {
  return crypto
    .createHash('sha512')
    .update(HYBRID_SIG_DOMAIN)
    .update(containerBytes)
    .digest();
}

/**
 * Hibrit Kuantum-Sonrası İmza Anahtar Çifti:
 * - Klasik: `Ed25519` (RFC 8032)
 * - Kuantum-Sonrası: `ML-DSA-65` (NIST FIPS 204)
 */
export function generateHybridSigningKeyPair(): HybridSigningKeyPair {
  const ed25519 = crypto.generateKeyPairSync('ed25519');
  const mldsa = crypto.generateKeyPairSync('ml-dsa-65');
  return {
    publicKey: {
      ed25519Spki: ed25519.publicKey.export({ type: 'spki', format: 'der' }),
      mldsa65Spki: mldsa.publicKey.export({ type: 'spki', format: 'der' }),
    },
    privateKey: {
      ed25519Pkcs8: ed25519.privateKey.export({ type: 'pkcs8', format: 'der' }),
      mldsa65Pkcs8: mldsa.privateKey.export({ type: 'pkcs8', format: 'der' }),
    },
  };
}

/**
 * Bir `.kdoc` kapsayıcısını hem `Ed25519` hem `ML-DSA-65` ile çift imzalar.
 */
export function signKdocContainer(
  containerBytes: Buffer | Uint8Array,
  signingPrivateKey: HybridSigningPrivateKey,
): Buffer {
  const digest = buildSigningDigest(containerBytes);
  try {
    const edPriv = crypto.createPrivateKey({
      key: signingPrivateKey.ed25519Pkcs8,
      format: 'der',
      type: 'pkcs8',
    });
    const pqPriv = crypto.createPrivateKey({
      key: signingPrivateKey.mldsa65Pkcs8,
      format: 'der',
      type: 'pkcs8',
    });

    const edSig = crypto.sign(null, digest, edPriv);
    const pqSig = crypto.sign(null, digest, pqPriv);

    const out = Buffer.alloc(4 + 1 + 2 + edSig.byteLength + 4 + pqSig.byteLength);
    let offset = 0;
    out.set(HYBRID_SIG_MAGIC, offset);
    offset += 4;
    out.writeUInt8(HYBRID_SIG_VERSION, offset);
    offset += 1;
    out.writeUInt16BE(edSig.byteLength, offset);
    offset += 2;
    out.set(edSig, offset);
    offset += edSig.byteLength;
    out.writeUInt32BE(pqSig.byteLength, offset);
    offset += 4;
    out.set(pqSig, offset);
    return out;
  } finally {
    zeroize(digest);
  }
}

/**
 * Hibrit `Ed25519 + ML-DSA-65` imzasını doğrular; her iki imza da geçerli olmalıdır.
 */
export function verifyKdocSignature(
  containerBytes: Buffer | Uint8Array,
  signatureEnvelope: Buffer | Uint8Array,
  signingPublicKey: HybridSigningPublicKey,
): boolean {
  const view = Buffer.isBuffer(signatureEnvelope)
    ? signatureEnvelope
    : Buffer.from(
        signatureEnvelope.buffer,
        signatureEnvelope.byteOffset,
        signatureEnvelope.byteLength,
      );

  if (view.byteLength < 11 || !view.subarray(0, 4).equals(HYBRID_SIG_MAGIC)) {
    return false;
  }
  if (view.readUInt8(4) !== HYBRID_SIG_VERSION) {
    return false;
  }

  const edLen = view.readUInt16BE(5);
  let offset = 7;
  if (edLen === 0 || offset + edLen + 4 > view.byteLength) {
    return false;
  }
  const edSig = view.subarray(offset, offset + edLen);
  offset += edLen;

  const pqLen = view.readUInt32BE(offset);
  offset += 4;
  if (pqLen === 0 || offset + pqLen !== view.byteLength) {
    return false;
  }
  const pqSig = view.subarray(offset, offset + pqLen);

  const digest = buildSigningDigest(containerBytes);
  try {
    const edPub = crypto.createPublicKey({
      key: signingPublicKey.ed25519Spki,
      format: 'der',
      type: 'spki',
    });
    const pqPub = crypto.createPublicKey({
      key: signingPublicKey.mldsa65Spki,
      format: 'der',
      type: 'spki',
    });

    const edOk = crypto.verify(null, digest, edPub, edSig);
    const pqOk = crypto.verify(null, digest, pqPub, pqSig);
    return edOk && pqOk;
  } catch {
    return false;
  } finally {
    zeroize(digest);
  }
}
