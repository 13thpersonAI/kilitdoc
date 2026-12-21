import crypto from 'node:crypto';
import { constantTimeEqual } from './cipher.js';
import { deriveSubkeysHkdfSha512 } from './kdf.js';
import { zeroize } from './memory.js';

export const KEY_COMMITMENT_LENGTH = 32; // 256-bit (128-bit collision security, CMT-4)
export const CONTAINER_SEAL_MAC_LENGTH = 16; // 128-bit whole-container authentication tag

const CMT4_HKDF_INFO = 'kilitdoc-v3-cmt4-key-commitment';
const SEAL_MAC_HKDF_INFO = 'kilitdoc-v3-container-seal-mac';

/**
 * Bellare-Hoang (CRYPTO 2022) CMT-4 yaklaşımıyla anahtar taahhüdü (key commitment) üretir.
 * Invisible Salamanders ve çoklu-anahtarlı çakışma saldırılarına karşı şifre çözmeden önce
 * anahtar + tuz + nonce + AAD başlık bağını kriptografik olarak kilitler.
 */
export function computeKeyCommitment(
  masterKey: Buffer | Uint8Array,
  salt: Buffer | Uint8Array,
  nonce: Buffer | Uint8Array,
  headerAad: Buffer | Uint8Array,
): Buffer {
  const commitKey = deriveSubkeysHkdfSha512(
    masterKey,
    salt,
    CMT4_HKDF_INFO,
    KEY_COMMITMENT_LENGTH,
  );
  let fullMac: Buffer | null = null;
  try {
    fullMac = crypto
      .createHmac('sha512', commitKey)
      .update(nonce)
      .update(headerAad)
      .digest();
    return Buffer.from(fullMac.subarray(0, KEY_COMMITMENT_LENGTH));
  } finally {
    zeroize(commitKey, fullMac);
  }
}

/**
 * CMT-4 anahtar taahhüdünü sabit zamanlı (`crypto.timingSafeEqual`) doğrular.
 */
export function verifyKeyCommitment(
  expectedCommitment: Buffer | Uint8Array,
  masterKey: Buffer | Uint8Array,
  salt: Buffer | Uint8Array,
  nonce: Buffer | Uint8Array,
  headerAad: Buffer | Uint8Array,
): boolean {
  if (expectedCommitment.byteLength !== KEY_COMMITMENT_LENGTH) {
    return false;
  }
  const computed = computeKeyCommitment(masterKey, salt, nonce, headerAad);
  try {
    return constantTimeEqual(computed, expectedCommitment);
  } finally {
    zeroize(computed);
  }
}

/**
 * Tüm `.kdoc` v3 kapsayıcısını (başlık + key commitment + STREAM gövdesi) kapsayan
 * 128-bit HKDF-türetmeli HMAC-SHA-512 mühür doğrulama etiketi üretir.
 */
export function computeContainerSealMac(
  masterKey: Buffer | Uint8Array,
  salt: Buffer | Uint8Array,
  headerAad: Buffer | Uint8Array,
  body: Buffer | Uint8Array,
): Buffer {
  const sealKey = deriveSubkeysHkdfSha512(
    masterKey,
    salt,
    SEAL_MAC_HKDF_INFO,
    32,
  );
  let fullMac: Buffer | null = null;
  try {
    fullMac = crypto
      .createHmac('sha512', sealKey)
      .update(headerAad)
      .update(body)
      .digest();
    return Buffer.from(fullMac.subarray(0, CONTAINER_SEAL_MAC_LENGTH));
  } finally {
    zeroize(sealKey, fullMac);
  }
}

/**
 * 128-bit kapsayıcı mühür MAC etiketini sabit zamanlı olarak doğrular.
 */
export function verifyContainerSealMac(
  expectedMac: Buffer | Uint8Array,
  masterKey: Buffer | Uint8Array,
  salt: Buffer | Uint8Array,
  headerAad: Buffer | Uint8Array,
  body: Buffer | Uint8Array,
): boolean {
  if (expectedMac.byteLength !== CONTAINER_SEAL_MAC_LENGTH) {
    return false;
  }
  const computed = computeContainerSealMac(masterKey, salt, headerAad, body);
  try {
    return constantTimeEqual(computed, expectedMac);
  } finally {
    zeroize(computed);
  }
}
