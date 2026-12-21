import crypto from 'node:crypto';
import { KilitDocError } from './errors.js';
import { zeroize } from './memory.js';

const CHACHA20_CONSTANTS = new Uint32Array([
  0x61707865, 0x3320646e, 0x79622d32, 0x6b206574,
]);
const POLY1305_PRIME = (1n << 130n) - 5n;
const POLY1305_R_CLAMP = 0x0ffffffc0ffffffc0ffffffc0fffffffn;
const MASK_128 = (1n << 128n) - 1n;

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

function chacha20Block(
  key: Uint8Array,
  counter: number,
  nonce: Uint8Array,
  out: Uint8Array,
): void {
  const init = new Uint32Array(16);
  init[0] = CHACHA20_CONSTANTS[0] ?? 0;
  init[1] = CHACHA20_CONSTANTS[1] ?? 0;
  init[2] = CHACHA20_CONSTANTS[2] ?? 0;
  init[3] = CHACHA20_CONSTANTS[3] ?? 0;

  for (let i = 0; i < 8; i += 1) {
    init[4 + i] = readU32LE(key, i * 4);
  }
  init[12] = counter >>> 0;
  init[13] = readU32LE(nonce, 0);
  init[14] = readU32LE(nonce, 4);
  init[15] = readU32LE(nonce, 8);

  const work = new Uint32Array(init);
  for (let round = 0; round < 10; round += 1) {
    // Column rounds
    quarterRound(work, 0, 4, 8, 12);
    quarterRound(work, 1, 5, 9, 13);
    quarterRound(work, 2, 6, 10, 14);
    quarterRound(work, 3, 7, 11, 15);
    // Diagonal rounds
    quarterRound(work, 0, 5, 10, 15);
    quarterRound(work, 1, 6, 11, 12);
    quarterRound(work, 2, 7, 8, 13);
    quarterRound(work, 3, 4, 9, 14);
  }

  for (let i = 0; i < 16; i += 1) {
    writeU32LE(out, i * 4, ((work[i] ?? 0) + (init[i] ?? 0)) >>> 0);
  }

  init.fill(0);
  work.fill(0);
}

function chacha20Xor(
  key: Uint8Array,
  initialCounter: number,
  nonce: Uint8Array,
  input: Uint8Array,
): Buffer {
  const blocksNeeded = Math.ceil(input.byteLength / 64);
  if (initialCounter < 0 || initialCounter + blocksNeeded > 0xffffffff) {
    throw new KilitDocError(
      'FILE_TOO_LARGE',
      'ChaCha20 32-bit blok sayacı taşma sınırını aşıyor.',
    );
  }
  const out = Buffer.allocUnsafe(input.byteLength);
  const block = new Uint8Array(64);
  let counter = initialCounter >>> 0;

  try {
    for (let offset = 0; offset < input.byteLength; offset += 64) {
      chacha20Block(key, counter, nonce, block);
      counter = (counter + 1) >>> 0;
      const chunkLen = Math.min(64, input.byteLength - offset);
      for (let i = 0; i < chunkLen; i += 1) {
        out[offset + i] = (input[offset + i] ?? 0) ^ (block[i] ?? 0);
      }
    }
    return out;
  } finally {
    block.fill(0);
  }
}

function bytesToLittleEndianBigInt(bytes: Uint8Array, start: number, len: number): bigint {
  let acc = 0n;
  for (let i = len - 1; i >= 0; i -= 1) {
    acc = (acc << 8n) | BigInt(bytes[start + i] ?? 0);
  }
  return acc;
}

function bigIntToLittleEndian16(value: bigint): Buffer {
  const out = Buffer.alloc(16);
  let v = value & MASK_128;
  for (let i = 0; i < 16; i += 1) {
    out[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return out;
}

function poly1305UpdateChunks(
  accInitial: bigint,
  r: bigint,
  data: Uint8Array,
): bigint {
  let acc = accInitial;
  for (let offset = 0; offset < data.byteLength; offset += 16) {
    const chunkLen = Math.min(16, data.byteLength - offset);
    let n = bytesToLittleEndianBigInt(data, offset, chunkLen);
    n |= 1n << BigInt(chunkLen * 8);
    acc = ((acc + n) * r) % POLY1305_PRIME;
  }
  return acc;
}

function poly1305Pad16(acc: bigint, r: bigint, dataLen: number): bigint {
  const rem = dataLen % 16;
  if (rem === 0) {
    return acc;
  }
  // RFC 8439: zero pad bytes belong to the same 16-byte block as the trailing bytes.
  // Because `poly1305UpdateChunks` processes trailing <16B with `1 << (chunkLen * 8)`,
  // we handle AAD and ciphertext padded to 16-byte boundaries directly in computeAeadPoly1305Tag.
  void r;
  return acc;
}

function poly1305UpdatePadded16(
  accInitial: bigint,
  r: bigint,
  data: Uint8Array,
): bigint {
  let acc = accInitial;
  const fullLen = data.byteLength - (data.byteLength % 16);
  for (let offset = 0; offset < fullLen; offset += 16) {
    const n = bytesToLittleEndianBigInt(data, offset, 16) | (1n << 128n);
    acc = ((acc + n) * r) % POLY1305_PRIME;
  }
  const rem = data.byteLength - fullLen;
  if (rem > 0) {
    // Trailing bytes padded with zeros to 16 bytes -> always a full 16-byte block (high bit at 128)
    const block = new Uint8Array(16);
    block.set(data.subarray(fullLen), 0);
    const n = bytesToLittleEndianBigInt(block, 0, 16) | (1n << 128n);
    acc = ((acc + n) * r) % POLY1305_PRIME;
    block.fill(0);
  }
  return acc;
}

function computeAeadPoly1305Tag(
  polyKey: Uint8Array,
  aad: Uint8Array,
  ciphertext: Uint8Array,
): Buffer {
  const r = bytesToLittleEndianBigInt(polyKey, 0, 16) & POLY1305_R_CLAMP;
  const s = bytesToLittleEndianBigInt(polyKey, 16, 16);

  let acc = 0n;
  acc = poly1305UpdatePadded16(acc, r, aad);
  acc = poly1305UpdatePadded16(acc, r, ciphertext);

  const lengthsBlock = Buffer.alloc(16);
  lengthsBlock.writeBigUInt64LE(BigInt(aad.byteLength), 0);
  lengthsBlock.writeBigUInt64LE(BigInt(ciphertext.byteLength), 8);
  acc = poly1305UpdateChunks(acc, r, lengthsBlock);

  void poly1305Pad16;
  return bigIntToLittleEndian16(acc + s);
}

/**
 * IETF RFC 8439 uyumlu saf TypeScript ChaCha20-Poly1305 AEAD şifreleme.
 * Electron BoringSSL gibi `chacha20-poly1305` desteklemeyen ortamlarda OpenSSL ile
 * bit-bazında birebir uyumlu yedek motor olarak kullanılır.
 */
export function rfc8439EncryptChaCha20Poly1305(
  key: Uint8Array,
  nonce: Uint8Array,
  plaintext: Uint8Array,
  aad: Uint8Array,
): { ciphertext: Buffer; authTag: Buffer } {
  if (key.byteLength !== 32 || nonce.byteLength !== 12) {
    throw new KilitDocError(
      'INVALID_FORMAT',
      'ChaCha20-Poly1305 için 32 bayt anahtar ve 12 bayt nonce gereklidir.',
    );
  }

  const otkBlock = new Uint8Array(64);
  try {
    chacha20Block(key, 0, nonce, otkBlock);
    const polyKey = otkBlock.subarray(0, 32);
    const ciphertext = chacha20Xor(key, 1, nonce, plaintext);
    const authTag = computeAeadPoly1305Tag(polyKey, aad, ciphertext);
    return { ciphertext, authTag };
  } finally {
    zeroize(otkBlock);
  }
}

/**
 * IETF RFC 8439 uyumlu saf TypeScript ChaCha20-Poly1305 AEAD çözme.
 * Önce sabit zamanlı Poly1305 etiketini doğrular; başarısızsa düz metin üretmeden `AUTH_FAILED` fırlatır.
 */
export function rfc8439DecryptChaCha20Poly1305(
  key: Uint8Array,
  nonce: Uint8Array,
  ciphertext: Uint8Array,
  authTag: Uint8Array,
  aad: Uint8Array,
): Buffer {
  if (key.byteLength !== 32 || nonce.byteLength !== 12 || authTag.byteLength !== 16) {
    throw new KilitDocError(
      'AUTH_FAILED',
      'Kimlik doğrulama başarısız: anahtar hatalı veya dosya bütünlüğü bozulmuş.',
    );
  }

  const otkBlock = new Uint8Array(64);
  let expectedTag: Buffer | null = null;
  try {
    chacha20Block(key, 0, nonce, otkBlock);
    const polyKey = otkBlock.subarray(0, 32);
    expectedTag = computeAeadPoly1305Tag(polyKey, aad, ciphertext);
    if (!crypto.timingSafeEqual(expectedTag, authTag)) {
      throw new KilitDocError(
        'AUTH_FAILED',
        'Kimlik doğrulama başarısız: anahtar hatalı veya dosya bütünlüğü bozulmuş.',
      );
    }
    return chacha20Xor(key, 1, nonce, ciphertext);
  } finally {
    zeroize(otkBlock, expectedTag);
  }
}
