import {
  AES_256_KEY_LENGTH,
  AES_GCM_AUTH_TAG_LENGTH,
  AES_GCM_NONCE_LENGTH,
  decryptAes256Gcm,
  encryptAes256Gcm,
} from './cipher.js';
import { KilitDocError } from './errors.js';
import { deriveSubkeysHkdfSha512 } from './kdf.js';
import { KEY_COMMITMENT_LENGTH } from './keyCommitment.js';
import { zeroize } from './memory.js';
import {
  XCHACHA20_AUTH_TAG_LENGTH,
  XCHACHA20_KEY_LENGTH,
  XCHACHA20_NONCE_LENGTH,
  decryptXChaCha20Poly1305,
  encryptXChaCha20Poly1305,
} from './xchacha20poly1305.js';

export const STREAM_CHUNK_SIZE = 64 * 1024; // 64 KiB (age / Tink / libsodium secretstream)
const STREAM_FRAME_HEADER_SIZE = 5; // UInt32BE cipherLen + UInt8 isFinal
const STREAM_MAX_FRAME_CIPHER_SIZE =
  STREAM_CHUNK_SIZE + AES_GCM_AUTH_TAG_LENGTH;

export type StreamCipherMode =
  | 'aes-256-gcm'
  | 'xchacha20-poly1305'
  | 'cascade-aes-xchacha';

const STREAM_HKDF_AES_KEY = 'kilitdoc-v3-stream-aes-key';
const STREAM_HKDF_XCHACHA_KEY = 'kilitdoc-v3-stream-xchacha-key';
const STREAM_HKDF_XCHACHA_NONCE = 'kilitdoc-v3-stream-xchacha-base-nonce';

function deriveChunkNonce12(
  baseNonce12: Uint8Array,
  chunkIndex: bigint,
  isFinal: number,
): Buffer {
  const out = Buffer.from(baseNonce12);
  const counterBuf = Buffer.alloc(8);
  counterBuf.writeBigUInt64BE(chunkIndex, 0);
  for (let i = 0; i < 8; i += 1) {
    out[i] = (out[i] ?? 0) ^ (counterBuf[i] ?? 0);
  }
  out[11] = (out[11] ?? 0) ^ (isFinal & 0x01);
  return out;
}

function deriveChunkNonce24(
  baseNonce24: Uint8Array,
  chunkIndex: bigint,
  isFinal: number,
): Buffer {
  const out = Buffer.from(baseNonce24);
  const counterBuf = Buffer.alloc(8);
  counterBuf.writeBigUInt64BE(chunkIndex, 0);
  for (let i = 0; i < 8; i += 1) {
    out[i] = (out[i] ?? 0) ^ (counterBuf[i] ?? 0);
  }
  out[23] = (out[23] ?? 0) ^ (isFinal & 0x01);
  return out;
}

function buildChunkAad(
  headerAad: Uint8Array,
  keyCommitment: Uint8Array,
  chunkIndex: bigint,
  isFinal: number,
): Buffer {
  const aad = Buffer.alloc(headerAad.byteLength + KEY_COMMITMENT_LENGTH + 9);
  aad.set(headerAad, 0);
  aad.set(keyCommitment, headerAad.byteLength);
  aad.writeBigUInt64BE(chunkIndex, headerAad.byteLength + KEY_COMMITMENT_LENGTH);
  aad.writeUInt8(
    isFinal & 0x01,
    headerAad.byteLength + KEY_COMMITMENT_LENGTH + 8,
  );
  return aad;
}

interface StreamKeyMaterial {
  readonly aesKey: Buffer;
  readonly xchachaKey: Buffer;
  readonly xchachaBaseNonce24: Buffer;
}

function deriveStreamKeyMaterial(
  masterKey: Buffer | Uint8Array,
  salt: Buffer | Uint8Array,
  primaryNonce12: Buffer | Uint8Array,
): StreamKeyMaterial {
  let aesKey: Buffer | null = null;
  let xchachaKey: Buffer | null = null;
  let xchachaBaseNonce24: Buffer | null = null;
  try {
    aesKey = deriveSubkeysHkdfSha512(
      masterKey,
      salt,
      STREAM_HKDF_AES_KEY,
      AES_256_KEY_LENGTH,
    );
    xchachaKey = deriveSubkeysHkdfSha512(
      masterKey,
      salt,
      STREAM_HKDF_XCHACHA_KEY,
      XCHACHA20_KEY_LENGTH,
    );
    xchachaBaseNonce24 = deriveSubkeysHkdfSha512(
      masterKey,
      salt,
      STREAM_HKDF_XCHACHA_NONCE,
      XCHACHA20_NONCE_LENGTH,
    );
    for (let i = 0; i < AES_GCM_NONCE_LENGTH; i += 1) {
      xchachaBaseNonce24[i] =
        (xchachaBaseNonce24[i] ?? 0) ^ (primaryNonce12[i] ?? 0);
    }
    return { aesKey, xchachaKey, xchachaBaseNonce24 };
  } catch (err: unknown) {
    zeroize(aesKey, xchachaKey, xchachaBaseNonce24);
    throw err;
  }
}

/**
 * 64 KiB STREAM parçalı AEAD şifreleme (Hoang-Reyhanitabar-Rogaway-Vizár / age / Tink yaklaşımı).
 * Her parça benzersiz nonce + sıra numarası (`chunkIndex`) + bitiş bayrağı (`isFinal`) + CMT-4
 * anahtar taahhüdüne bağlanarak kesme, parça silme, kopyalama ve yeniden sıralamayı önler.
 */
export function encryptStreamChunks(
  plaintext: Buffer | Uint8Array,
  masterKey: Buffer | Uint8Array,
  salt: Buffer | Uint8Array,
  primaryNonce12: Buffer | Uint8Array,
  headerAad: Buffer | Uint8Array,
  keyCommitment: Buffer | Uint8Array,
  mode: StreamCipherMode,
): Buffer {
  if (keyCommitment.byteLength !== KEY_COMMITMENT_LENGTH) {
    throw new KilitDocError(
      'INVALID_FORMAT',
      'STREAM şifreleme için geçersiz CMT-4 anahtar taahhüt uzunluğu.',
    );
  }
  const { aesKey, xchachaKey, xchachaBaseNonce24 } = deriveStreamKeyMaterial(
    masterKey,
    salt,
    primaryNonce12,
  );

  const frames: Buffer[] = [];
  const totalLen = plaintext.byteLength;
  const chunkCount = totalLen === 0 ? 1 : Math.ceil(totalLen / STREAM_CHUNK_SIZE);

  try {
    for (let i = 0; i < chunkCount; i += 1) {
      const start = i * STREAM_CHUNK_SIZE;
      const end = Math.min(totalLen, start + STREAM_CHUNK_SIZE);
      const chunk = plaintext.subarray(start, end);
      const isFinal = i === chunkCount - 1 ? 1 : 0;
      const chunkIndex = BigInt(i);
      const chunkAad = buildChunkAad(
        headerAad,
        keyCommitment,
        chunkIndex,
        isFinal,
      );

      let chunkNonce12: Buffer | null = null;
      let chunkNonce24: Buffer | null = null;
      let innerBundle: Buffer | null = null;
      let chunkCiphertext: Buffer | null = null;
      let chunkTag: Buffer | null = null;

      try {
        if (mode === 'aes-256-gcm') {
          chunkNonce12 = deriveChunkNonce12(primaryNonce12, chunkIndex, isFinal);
          const enc = encryptAes256Gcm(aesKey, chunk, chunkAad, chunkNonce12);
          chunkCiphertext = enc.ciphertext;
          chunkTag = enc.authTag;
        } else if (mode === 'xchacha20-poly1305') {
          chunkNonce24 = deriveChunkNonce24(
            xchachaBaseNonce24,
            chunkIndex,
            isFinal,
          );
          const enc = encryptXChaCha20Poly1305(
            xchachaKey,
            chunkNonce24,
            chunk,
            chunkAad,
          );
          chunkCiphertext = enc.ciphertext;
          chunkTag = enc.authTag;
        } else {
          // Çift Kaskad: iç AES-256-GCM + dış XChaCha20-Poly1305
          chunkNonce12 = deriveChunkNonce12(primaryNonce12, chunkIndex, isFinal);
          chunkNonce24 = deriveChunkNonce24(
            xchachaBaseNonce24,
            chunkIndex,
            isFinal,
          );
          const inner = encryptAes256Gcm(aesKey, chunk, chunkAad, chunkNonce12);
          innerBundle = Buffer.concat([inner.ciphertext, inner.authTag]);
          zeroize(inner.ciphertext, inner.authTag);
          const outer = encryptXChaCha20Poly1305(
            xchachaKey,
            chunkNonce24,
            innerBundle,
            chunkAad,
          );
          chunkCiphertext = outer.ciphertext;
          chunkTag = outer.authTag;
        }

        const frame = Buffer.alloc(
          STREAM_FRAME_HEADER_SIZE +
            chunkCiphertext.byteLength +
            chunkTag.byteLength,
        );
        frame.writeUInt32BE(chunkCiphertext.byteLength, 0);
        frame.writeUInt8(isFinal, 4);
        frame.set(chunkCiphertext, STREAM_FRAME_HEADER_SIZE);
        frame.set(chunkTag, STREAM_FRAME_HEADER_SIZE + chunkCiphertext.byteLength);
        frames.push(frame);
      } finally {
        zeroize(
          chunkAad,
          chunkNonce12,
          chunkNonce24,
          innerBundle,
          chunkCiphertext,
          chunkTag,
        );
      }
    }

    return Buffer.concat(frames);
  } finally {
    zeroize(aesKey, xchachaKey, xchachaBaseNonce24);
  }
}

/**
 * 64 KiB STREAM çerçevelerini sırayla çözer; kesme, yeniden sıralama, parça silme,
 * kopyalama veya `isFinal` manipülasyonunda `AUTH_FAILED` fırlatıp tüm kısmi veriyi sıfırlar.
 */
export function decryptStreamChunks(
  streamBody: Buffer | Uint8Array,
  masterKey: Buffer | Uint8Array,
  salt: Buffer | Uint8Array,
  primaryNonce12: Buffer | Uint8Array,
  headerAad: Buffer | Uint8Array,
  keyCommitment: Buffer | Uint8Array,
  mode: StreamCipherMode,
): Buffer {
  if (keyCommitment.byteLength !== KEY_COMMITMENT_LENGTH) {
    throw new KilitDocError(
      'AUTH_FAILED',
      'Kimlik doğrulama başarısız: anahtar taahhüdü geçersiz.',
    );
  }
  const view = Buffer.isBuffer(streamBody)
    ? streamBody
    : Buffer.from(streamBody.buffer, streamBody.byteOffset, streamBody.byteLength);

  if (view.byteLength < STREAM_FRAME_HEADER_SIZE + XCHACHA20_AUTH_TAG_LENGTH) {
    throw new KilitDocError(
      'AUTH_FAILED',
      'Kimlik doğrulama başarısız: STREAM verisi eksik veya kesilmiş.',
    );
  }

  const { aesKey, xchachaKey, xchachaBaseNonce24 } = deriveStreamKeyMaterial(
    masterKey,
    salt,
    primaryNonce12,
  );

  const decryptedParts: Buffer[] = [];
  let offset = 0;
  let chunkIndex = 0n;
  let sawFinal = false;

  try {
    while (offset < view.byteLength) {
      if (sawFinal) {
        throw new KilitDocError(
          'AUTH_FAILED',
          'Kimlik doğrulama başarısız: son STREAM parçasından sonra beklenmeyen veri bulundu.',
        );
      }
      if (offset + STREAM_FRAME_HEADER_SIZE > view.byteLength) {
        throw new KilitDocError(
          'AUTH_FAILED',
          'Kimlik doğrulama başarısız: STREAM parça başlığı kesilmiş.',
        );
      }

      const cipherLen = view.readUInt32BE(offset);
      const isFinal = view.readUInt8(offset + 4);
      if (
        (isFinal !== 0 && isFinal !== 1) ||
        cipherLen > STREAM_MAX_FRAME_CIPHER_SIZE
      ) {
        throw new KilitDocError(
          'AUTH_FAILED',
          'Kimlik doğrulama başarısız: STREAM parça çerçevesi geçersiz.',
        );
      }

      const frameEnd =
        offset + STREAM_FRAME_HEADER_SIZE + cipherLen + XCHACHA20_AUTH_TAG_LENGTH;
      if (frameEnd > view.byteLength) {
        throw new KilitDocError(
          'AUTH_FAILED',
          'Kimlik doğrulama başarısız: STREAM parçası eksik veya bozulmuş.',
        );
      }

      const chunkCiphertext = view.subarray(
        offset + STREAM_FRAME_HEADER_SIZE,
        offset + STREAM_FRAME_HEADER_SIZE + cipherLen,
      );
      const chunkTag = view.subarray(
        offset + STREAM_FRAME_HEADER_SIZE + cipherLen,
        frameEnd,
      );
      const chunkAad = buildChunkAad(
        headerAad,
        keyCommitment,
        chunkIndex,
        isFinal,
      );

      let chunkNonce12: Buffer | null = null;
      let chunkNonce24: Buffer | null = null;
      let innerBundle: Buffer | null = null;

      try {
        let plainChunk: Buffer;
        if (mode === 'aes-256-gcm') {
          chunkNonce12 = deriveChunkNonce12(primaryNonce12, chunkIndex, isFinal);
          plainChunk = decryptAes256Gcm(
            aesKey,
            chunkNonce12,
            chunkCiphertext,
            chunkTag,
            chunkAad,
          );
        } else if (mode === 'xchacha20-poly1305') {
          chunkNonce24 = deriveChunkNonce24(
            xchachaBaseNonce24,
            chunkIndex,
            isFinal,
          );
          plainChunk = decryptXChaCha20Poly1305(
            xchachaKey,
            chunkNonce24,
            chunkCiphertext,
            chunkTag,
            chunkAad,
          );
        } else {
          chunkNonce12 = deriveChunkNonce12(primaryNonce12, chunkIndex, isFinal);
          chunkNonce24 = deriveChunkNonce24(
            xchachaBaseNonce24,
            chunkIndex,
            isFinal,
          );
          innerBundle = decryptXChaCha20Poly1305(
            xchachaKey,
            chunkNonce24,
            chunkCiphertext,
            chunkTag,
            chunkAad,
          );
          if (innerBundle.byteLength < AES_GCM_AUTH_TAG_LENGTH) {
            throw new KilitDocError(
              'AUTH_FAILED',
              'Kimlik doğrulama başarısız: iç STREAM doğrulama etiketi eksik.',
            );
          }
          const innerCtLen = innerBundle.byteLength - AES_GCM_AUTH_TAG_LENGTH;
          plainChunk = decryptAes256Gcm(
            aesKey,
            chunkNonce12,
            innerBundle.subarray(0, innerCtLen),
            innerBundle.subarray(innerCtLen),
            chunkAad,
          );
        }

        decryptedParts.push(plainChunk);
        offset = frameEnd;
        chunkIndex += 1n;
        if (isFinal === 1) {
          sawFinal = true;
        }
      } finally {
        zeroize(chunkAad, chunkNonce12, chunkNonce24, innerBundle);
      }
    }

    if (!sawFinal) {
      throw new KilitDocError(
        'AUTH_FAILED',
        'Kimlik doğrulama başarısız: akış sonlandırma (isFinal) parçası eksik.',
      );
    }

    const result = Buffer.concat(decryptedParts);
    for (const part of decryptedParts) {
      zeroize(part);
    }
    return result;
  } catch (err: unknown) {
    for (const part of decryptedParts) {
      zeroize(part);
    }
    throw err;
  } finally {
    zeroize(aesKey, xchachaKey, xchachaBaseNonce24);
  }
}
