import crypto from 'node:crypto';
import { constantTimeEqual } from './cipher.js';
import { KilitDocError } from './errors.js';
import { zeroize } from './memory.js';

const SHARE_MAGIC = Buffer.from('KSS1', 'ascii');
const SHARE_VERSION = 1;
const SHARE_HEADER_SIZE = 9; // 'KSS1'(4) + version(1) + k(1) + x(1) + secretLen(2 BE)
const SHARE_CHECKSUM_SIZE = 8; // SHA-256 truncated 64-bit integrity tag
const MAX_SHAMIR_SECRET_BYTES = 4096;

/**
 * Sabit-zamanlı GF(256) çarpımı (AES Rijndael indirgenemez polinomu: 0x11B).
 * Gizli veriye bağlı bellek/tablo indeksi kullanmaz (önbellek zamanlama dirençli).
 */
function gf256Mul(a: number, b: number): number {
  let result = 0;
  let x = a & 0xff;
  let y = b & 0xff;
  for (let i = 0; i < 8; i += 1) {
    const mask = -(y & 1) & 0xff;
    result ^= x & mask;
    const carryMask = -((x >>> 7) & 1) & 0xff;
    x = ((x << 1) ^ (0x1b & carryMask)) & 0xff;
    y >>>= 1;
  }
  return result;
}

/**
 * GF(256) üzerinde Fermat küçük teoremiyle sabit-zamanlı çarpımsal ters: a^254.
 */
function gf256Inv(a: number): number {
  const base = a & 0xff;
  if (base === 0) {
    throw new KilitDocError(
      'INVALID_FORMAT',
      'Shamir GF(256) sıfırın tersi alınamaz.',
    );
  }
  let res = 1;
  let cur = base;
  let exp = 254;
  for (let i = 0; i < 8; i += 1) {
    if ((exp & 1) !== 0) {
      res = gf256Mul(res, cur);
    }
    cur = gf256Mul(cur, cur);
    exp >>>= 1;
  }
  return res;
}

function computeShareChecksum(body: Uint8Array): Buffer {
  return crypto
    .createHash('sha256')
    .update(body)
    .digest()
    .subarray(0, SHARE_CHECKSUM_SIZE);
}

/**
 * Shamir's Secret Sharing (k-of-n) ile bir erişim anahtarını veya Keyfile sırrını
 * GF(256) üzerinde `n` adet doğrulanabilir paya böler. Herhangi `k` pay sırrı eksiksiz
 * geri kurar; `k - 1` pay bilgi-kuramsal olarak sıfır bilgi verir.
 */
export function splitSecretShamir(
  secret: Buffer | Uint8Array,
  thresholdK: number,
  totalSharesN: number,
): Buffer[] {
  if (
    secret.byteLength === 0 ||
    secret.byteLength > MAX_SHAMIR_SECRET_BYTES
  ) {
    throw new KilitDocError(
      'INVALID_KEY_POLICY',
      `Shamir sırrı 1..${MAX_SHAMIR_SECRET_BYTES} bayt arasında olmalıdır.`,
    );
  }
  if (
    !Number.isInteger(thresholdK) ||
    !Number.isInteger(totalSharesN) ||
    thresholdK < 2 ||
    thresholdK > totalSharesN ||
    totalSharesN > 255
  ) {
    throw new KilitDocError(
      'INVALID_KEY_POLICY',
      'Shamir eşik parametreleri 2 <= K <= N <= 255 kuralına uymalıdır.',
    );
  }

  const secretLen = secret.byteLength;
  const randomCoeffs = crypto.randomBytes(secretLen * (thresholdK - 1));
  const shares: Buffer[] = [];

  try {
    const yBuffers = Array.from({ length: totalSharesN }, () =>
      Buffer.alloc(secretLen),
    );

    for (let byteIdx = 0; byteIdx < secretLen; byteIdx += 1) {
      const coeffBase = byteIdx * (thresholdK - 1);
      for (let shareIdx = 0; shareIdx < totalSharesN; shareIdx += 1) {
        const x = shareIdx + 1; // x in [1..N]
        // Horner yöntemiyle f(x) = a_0 + a_1*x + ... + a_{k-1}*x^{k-1}
        let acc = 0;
        for (let deg = thresholdK - 1; deg >= 1; deg -= 1) {
          acc = gf256Mul(acc, x) ^ (randomCoeffs[coeffBase + deg - 1] ?? 0);
        }
        acc = gf256Mul(acc, x) ^ (secret[byteIdx] ?? 0);
        yBuffers[shareIdx]![byteIdx] = acc;
      }
    }

    for (let shareIdx = 0; shareIdx < totalSharesN; shareIdx += 1) {
      const x = shareIdx + 1;
      const yBuf = yBuffers[shareIdx]!;
      const bodyLen = SHARE_HEADER_SIZE + secretLen;
      const out = Buffer.alloc(bodyLen + SHARE_CHECKSUM_SIZE);
      out.set(SHARE_MAGIC, 0);
      out.writeUInt8(SHARE_VERSION, 4);
      out.writeUInt8(thresholdK, 5);
      out.writeUInt8(x, 6);
      out.writeUInt16BE(secretLen, 7);
      out.set(yBuf, SHARE_HEADER_SIZE);
      out.set(computeShareChecksum(out.subarray(0, bodyLen)), bodyLen);
      shares.push(out);
      zeroize(yBuf);
    }

    return shares;
  } finally {
    zeroize(randomCoeffs);
  }
}

interface ParsedShare {
  readonly k: number;
  readonly x: number;
  readonly secretLen: number;
  readonly y: Uint8Array;
}

/**
 * Shamir's Secret Sharing paylarını checksum, eşik ve benzersiz koordinat açısından
 * doğrulayarak `x = 0` noktasında Lagrange enterpolasyonuyla sırrı geri kurar.
 */
export function combineSharesShamir(
  shares: ReadonlyArray<Buffer | Uint8Array>,
): Buffer {
  if (!Array.isArray(shares) || shares.length < 2) {
    throw new KilitDocError(
      'INVALID_FORMAT',
      'Shamir geri kurulumu için en az 2 geçerli pay gereklidir.',
    );
  }

  const parsed: ParsedShare[] = [];
  const seenX = new Set<number>();

  for (const raw of shares) {
    const view = Buffer.isBuffer(raw)
      ? raw
      : Buffer.from(raw.buffer, raw.byteOffset, raw.byteLength);
    if (view.byteLength < SHARE_HEADER_SIZE + 1 + SHARE_CHECKSUM_SIZE) {
      throw new KilitDocError(
        'CORRUPTED_CONTAINER',
        'Shamir payı kesik veya geçersiz.',
      );
    }
    if (!view.subarray(0, 4).equals(SHARE_MAGIC)) {
      throw new KilitDocError(
        'INVALID_FORMAT',
        'Shamir pay başlık imzası (KSS1) geçersiz.',
      );
    }
    const version = view.readUInt8(4);
    const k = view.readUInt8(5);
    const x = view.readUInt8(6);
    const secretLen = view.readUInt16BE(7);
    const expectedLen = SHARE_HEADER_SIZE + secretLen + SHARE_CHECKSUM_SIZE;
    if (
      version !== SHARE_VERSION ||
      k < 2 ||
      x === 0 ||
      secretLen === 0 ||
      secretLen > MAX_SHAMIR_SECRET_BYTES ||
      view.byteLength !== expectedLen
    ) {
      throw new KilitDocError(
        'CORRUPTED_CONTAINER',
        'Shamir pay parametreleri veya uzunluğu geçersiz.',
      );
    }

    const bodyEnd = SHARE_HEADER_SIZE + secretLen;
    const expectedChecksum = computeShareChecksum(view.subarray(0, bodyEnd));
    const actualChecksum = view.subarray(bodyEnd);
    if (!constantTimeEqual(expectedChecksum, actualChecksum)) {
      throw new KilitDocError(
        'INTEGRITY_MISMATCH',
        'Shamir payının SHA-256 bütünlük doğrulaması başarısız oldu.',
      );
    }

    if (seenX.has(x)) {
      throw new KilitDocError(
        'INVALID_FORMAT',
        'Aynı Shamir payı birden fazla kez kullanılamaz.',
      );
    }
    seenX.add(x);

    parsed.push({
      k,
      x,
      secretLen,
      y: view.subarray(SHARE_HEADER_SIZE, bodyEnd),
    });
  }

  const ref = parsed[0]!;
  for (const item of parsed) {
    if (item.k !== ref.k || item.secretLen !== ref.secretLen) {
      throw new KilitDocError(
        'INVALID_FORMAT',
        'Shamir payları aynı sır grubuna ait değil.',
      );
    }
  }
  if (parsed.length < ref.k) {
    throw new KilitDocError(
      'INVALID_KEY_POLICY',
      `Yetersiz Shamir payı: en az ${ref.k} pay gereklidir.`,
    );
  }

  const subset = parsed.slice(0, ref.k);
  const lagrangeAtZero = new Uint8Array(subset.length);

  for (let i = 0; i < subset.length; i += 1) {
    let numerator = 1;
    let denominator = 1;
    const xi = subset[i]!.x;
    for (let j = 0; j < subset.length; j += 1) {
      if (i === j) {
        continue;
      }
      const xj = subset[j]!.x;
      numerator = gf256Mul(numerator, xj);
      denominator = gf256Mul(denominator, xj ^ xi);
    }
    lagrangeAtZero[i] = gf256Mul(numerator, gf256Inv(denominator));
  }

  const secret = Buffer.alloc(ref.secretLen);
  try {
    for (let byteIdx = 0; byteIdx < ref.secretLen; byteIdx += 1) {
      let acc = 0;
      for (let i = 0; i < subset.length; i += 1) {
        acc ^= gf256Mul(subset[i]!.y[byteIdx] ?? 0, lagrangeAtZero[i] ?? 0);
      }
      secret[byteIdx] = acc;
    }
    return secret;
  } finally {
    lagrangeAtZero.fill(0);
  }
}
