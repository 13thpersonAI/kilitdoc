import crypto from 'node:crypto';
import {
  rfc8439DecryptChaCha20Poly1305,
  rfc8439EncryptChaCha20Poly1305,
} from './chacha20poly1305.js';
import { KilitDocError } from './errors.js';
import { zeroize } from './memory.js';

export const XCHACHA20_KEY_LENGTH = 32; // 256-bit
export const XCHACHA20_NONCE_LENGTH = 24; // 192-bit
export const XCHACHA20_AUTH_TAG_LENGTH = 16; // 128-bit
const HCHACHA20_NONCE_LENGTH = 16; // 128-bit

const CHACHA20_CONSTANTS = new Uint32Array([
  0x61707865, 0x3320646e, 0x79622d32, 0x6b206574,
]);

let nativeChaChaSupported: boolean | null = null;

function isNativeChaCha20Poly1305Supported(): boolean {
  if (nativeChaChaSupported === null) {
    nativeChaChaSupported = crypto
      .getCiphers()
      .includes('chacha20-poly1305');
  }
  return nativeChaChaSupported;
}

function rotl32(v: number, bits: number): number {
  return ((v << bits) | (v >>> (32 - bits))) >>> 0;
}

function readU32LE(buf: Uint8Array, offset: number): number {
  return (
    ((buf[offset] ?? 0) |
      ((buf[offset + 1] ?? 0) << 8) |
      ((buf[offset + 2] ?? 0) << 16) |
      ((buf[offset + 3] ?? 0) << 24)) >>>
    0
  );
}

function writeU32LE(buf: Uint8Array, offset: number, val: number): void {
  buf[offset] = val & 0xff;
  buf[offset + 1] = (val >>> 8) & 0xff;
  buf[offset + 2] = (val >>> 16) & 0xff;
  buf[offset + 3] = (val >>> 24) & 0xff;
}

function quarterRound(
  s: Uint32Array,
  a: number,
  b: number,
  c: number,
  d: number,
): void {
  let sa = s[a] ?? 0;
  let sb = s[b] ?? 0;
  let sc = s[c] ?? 0;
  let sd = s[d] ?? 0;

  sa = (sa + sb) >>> 0;
  sd = rotl32(sd ^ sa, 16);
  sc = (sc + sd) >>> 0;
  sb = rotl32(sb ^ sc, 12);
  sa = (sa + sb) >>> 0;
  sd = rotl32(sd ^ sa, 8);
  sc = (sc + sd) >>> 0;
  sb = rotl32(sb ^ sc, 7);

  s[a] = sa;
  s[b] = sb;
  s[c] = sc;
  s[d] = sd;
}

export function generateXChaChaNonce(): Buffer {
  return crypto.randomBytes(XCHACHA20_NONCE_LENGTH);
}

/**
 * IETF `draft-irtf-cfrg-xchacha-03` §2.2 uyumlu HChaCha20 alt anahtar türetmesi.
 * 32 bayt anahtar ve 16 bayt nonce alır; başlangıç durumu eklenmeden `state[0..3]`
 * ve `state[12..15]` küçük-uçlu 32 baytlık alt anahtar olarak döndürülür.
 */
export function hchacha20(
  key: Uint8Array,
  nonce16: Uint8Array,
): Buffer {
  if (key.byteLength !== XCHACHA20_KEY_LENGTH) {
    throw new KilitDocError(
      'INVALID_FORMAT',
      `HChaCha20 anahtarı tam olarak ${XCHACHA20_KEY_LENGTH} bayt olmalıdır.`,
    );
  }
  if (nonce16.byteLength !== HCHACHA20_NONCE_LENGTH) {
    throw new KilitDocError(
      'INVALID_FORMAT',
      `HChaCha20 nonce değeri tam olarak ${HCHACHA20_NONCE_LENGTH} bayt olmalıdır.`,
    );
  }

  const state = new Uint32Array(16);
  try {
    state[0] = CHACHA20_CONSTANTS[0] ?? 0;
    state[1] = CHACHA20_CONSTANTS[1] ?? 0;
    state[2] = CHACHA20_CONSTANTS[2] ?? 0;
    state[3] = CHACHA20_CONSTANTS[3] ?? 0;

    for (let i = 0; i < 8; i += 1) {
      state[4 + i] = readU32LE(key, i * 4);
    }
    for (let i = 0; i < 4; i += 1) {
      state[12 + i] = readU32LE(nonce16, i * 4);
    }

    for (let round = 0; round < 10; round += 1) {
      quarterRound(state, 0, 4, 8, 12);
      quarterRound(state, 1, 5, 9, 13);
      quarterRound(state, 2, 6, 10, 14);
      quarterRound(state, 3, 7, 11, 15);
      quarterRound(state, 0, 5, 10, 15);
      quarterRound(state, 1, 6, 11, 12);
      quarterRound(state, 2, 7, 8, 13);
      quarterRound(state, 3, 4, 9, 14);
    }

    const out = Buffer.alloc(32);
    for (let i = 0; i < 4; i += 1) {
      writeU32LE(out, i * 4, state[i] ?? 0);
      writeU32LE(out, 16 + i * 4, state[12 + i] ?? 0);
    }
    return out;
  } finally {
    state.fill(0);
  }
}

/**
 * IETF `draft-irtf-cfrg-xchacha-03` uyumlu XChaCha20-Poly1305 (192-bit nonce) AEAD şifreleme.
 * OpenSSL varsa yerleşik `chacha20-poly1305`, BoringSSL gibi ortamlarda saf TS RFC 8439 kullanır.
 */
export function encryptXChaCha20Poly1305(
  key: Uint8Array,
  nonce24: Uint8Array,
  plaintext: Uint8Array,
  aad: Uint8Array,
): { ciphertext: Buffer; authTag: Buffer } {
  if (key.byteLength !== XCHACHA20_KEY_LENGTH) {
    throw new KilitDocError(
      'INVALID_FORMAT',
      `XChaCha20-Poly1305 anahtarı tam olarak ${XCHACHA20_KEY_LENGTH} bayt olmalıdır.`,
    );
  }
  if (nonce24.byteLength !== XCHACHA20_NONCE_LENGTH) {
    throw new KilitDocError(
      'INVALID_FORMAT',
      `XChaCha20-Poly1305 nonce değeri tam olarak ${XCHACHA20_NONCE_LENGTH} bayt olmalıdır.`,
    );
  }

  const subkey = hchacha20(key, nonce24.subarray(0, 16));
  const ietfNonce12 = Buffer.alloc(12);
  ietfNonce12.set(nonce24.subarray(16, 24), 4);

  try {
    if (isNativeChaCha20Poly1305Supported()) {
      const cipher = crypto.createCipheriv(
        'chacha20-poly1305',
        subkey,
        ietfNonce12,
        { authTagLength: XCHACHA20_AUTH_TAG_LENGTH },
      );
      cipher.setAAD(aad, { plaintextLength: plaintext.byteLength });
      const part = cipher.update(plaintext);
      const finalPart = cipher.final();
      const ciphertext =
        finalPart.byteLength === 0 ? part : Buffer.concat([part, finalPart]);
      const authTag = cipher.getAuthTag();
      if (finalPart.byteLength !== 0) {
        zeroize(part, finalPart);
      }
      return { ciphertext, authTag };
    }
    return rfc8439EncryptChaCha20Poly1305(subkey, ietfNonce12, plaintext, aad);
  } finally {
    zeroize(subkey, ietfNonce12);
  }
}

/**
 * IETF `draft-irtf-cfrg-xchacha-03` uyumlu XChaCha20-Poly1305 (192-bit nonce) AEAD çözme.
 */
export function decryptXChaCha20Poly1305(
  key: Uint8Array,
  nonce24: Uint8Array,
  ciphertext: Uint8Array,
  authTag: Uint8Array,
  aad: Uint8Array,
): Buffer {
  if (key.byteLength !== XCHACHA20_KEY_LENGTH) {
    throw new KilitDocError(
      'INVALID_FORMAT',
      `XChaCha20-Poly1305 anahtarı tam olarak ${XCHACHA20_KEY_LENGTH} bayt olmalıdır.`,
    );
  }
  if (nonce24.byteLength !== XCHACHA20_NONCE_LENGTH) {
    throw new KilitDocError(
      'CORRUPTED_CONTAINER',
      `XChaCha20-Poly1305 nonce değeri tam olarak ${XCHACHA20_NONCE_LENGTH} bayt olmalıdır.`,
    );
  }
  if (authTag.byteLength !== XCHACHA20_AUTH_TAG_LENGTH) {
    throw new KilitDocError(
      'CORRUPTED_CONTAINER',
      `XChaCha20-Poly1305 doğrulama etiketi tam olarak ${XCHACHA20_AUTH_TAG_LENGTH} bayt olmalıdır.`,
    );
  }

  const subkey = hchacha20(key, nonce24.subarray(0, 16));
  const ietfNonce12 = Buffer.alloc(12);
  ietfNonce12.set(nonce24.subarray(16, 24), 4);

  let part: Buffer | null = null;
  let finalPart: Buffer | null = null;
  try {
    if (isNativeChaCha20Poly1305Supported()) {
      const decipher = crypto.createDecipheriv(
        'chacha20-poly1305',
        subkey,
        ietfNonce12,
        { authTagLength: XCHACHA20_AUTH_TAG_LENGTH },
      );
      decipher.setAAD(aad, { plaintextLength: ciphertext.byteLength });
      decipher.setAuthTag(authTag);
      try {
        part = decipher.update(ciphertext);
        finalPart = decipher.final();
        if (finalPart.byteLength === 0) {
          const out = part;
          part = null;
          return out;
        }
        return Buffer.concat([part, finalPart]);
      } catch {
        throw new KilitDocError(
          'AUTH_FAILED',
          'Kimlik doğrulama başarısız: anahtar hatalı veya dosya bütünlüğü bozulmuş.',
        );
      }
    }
    return rfc8439DecryptChaCha20Poly1305(
      subkey,
      ietfNonce12,
      ciphertext,
      authTag,
      aad,
    );
  } finally {
    zeroize(subkey, ietfNonce12, part, finalPart);
  }
}
