import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import {
  rfc8439DecryptChaCha20Poly1305,
  rfc8439EncryptChaCha20Poly1305,
} from '../src/core/chacha20poly1305.js';
import {
  AES_GCM_AUTH_TAG_LENGTH,
  ARGON2ID_PROFILES,
  KDOC_CIPHER_AES_256_GCM,
  KDOC_CIPHER_CASCADE_AES_CHACHA,
  KDOC_FLAG_KEYFILE,
  KDOC_FLAG_PADDED,
  KDOC_HEADER_SIZE,
  KDOC_VERSION_1,
  KDOC_VERSION_2,
  PADME_MIN_FLOOR,
  combinePasswordWithKeyfile,
  computePadmePaddedLength,
  decryptCascadeAesChaCha,
  deriveSubkeysHkdfSha512,
  encryptCascadeAesChaCha,
  generateAccessKey,
  generateKeyfileBytes,
  generateNonce,
  generateQrMatrix,
  generateSalt,
  inspectKdocContainer,
  isKilitDocError,
  openKdoc,
  padPayloadBytes,
  readKeyfileBytes,
  resolveSecurityProfileFromParams,
  runCryptoSelfTest,
  sealKdoc,
  stringToSensitiveBuffer,
  unpadPayloadBytes,
  zeroize,
  type Argon2idParams,
  type KilitDocErrorCode,
} from '../src/core/index.js';

const FAST_KDF: Partial<Argon2idParams> = {
  memoryKiB: 1024,
  iterations: 1,
  parallelism: 1,
};

async function expectKilitDocErrorAsync(
  promise: Promise<unknown>,
  expectedCode: KilitDocErrorCode,
): Promise<void> {
  try {
    await promise;
  } catch (err: unknown) {
    expect(isKilitDocError(err)).toBe(true);
    if (isKilitDocError(err)) {
      expect(err.code).toBe(expectedCode);
      return;
    }
  }
  throw new Error(`Beklenen KilitDocError(${expectedCode}) fırlatılmadı.`);
}

function expectKilitDocErrorSync(
  fn: () => unknown,
  expectedCode: KilitDocErrorCode,
): void {
  try {
    fn();
  } catch (err: unknown) {
    expect(isKilitDocError(err)).toBe(true);
    if (isKilitDocError(err)) {
      expect(err.code).toBe(expectedCode);
      return;
    }
  }
  throw new Error(`Beklenen KilitDocError(${expectedCode}) fırlatılmadı.`);
}

function assertFinderPatternAt(
  modules: ReadonlyArray<ReadonlyArray<boolean>>,
  topRow: number,
  leftCol: number,
): void {
  for (let r = 0; r < 7; r += 1) {
    for (let c = 0; c < 7; c += 1) {
      const dist = Math.max(Math.abs(r - 3), Math.abs(c - 3));
      const expectedDark = dist !== 2;
      expect(modules[topRow + r]?.[leftCol + c]).toBe(expectedDark);
    }
  }
}

describe('KilitDoc v2.0 Ultra Pro — Kriptografi Çekirdeği Güvenlik Paketi', () => {
  let tempDir: string | null = null;

  afterEach(async () => {
    if (tempDir !== null) {
      await fs.rm(tempDir, { recursive: true, force: true });
      tempDir = null;
    }
  });

  describe('1. PADME Kriptografik Boyut Gizleme (src/core/padding.ts)', () => {
    it('4096 bayt altındaki tüm boyutları 4096 bayta, daha büyük boyutları <= ~%12 ek yükle PADME basamaklarına yuvarlar', () => {
      for (const small of [0, 1, 17, 128, 1024, 3999, 4096]) {
        expect(computePadmePaddedLength(small)).toBe(PADME_MIN_FLOOR);
      }

      // 4097 -> E=12, S=4, lastBits=8, step=256 -> 4352
      expect(computePadmePaddedLength(4097)).toBe(4352);
      expect(computePadmePaddedLength(4352)).toBe(4352);
      expect(computePadmePaddedLength(5000)).toBe(5120);
      // 100.000 -> E=16, S=5, lastBits=11, step=2048 -> 100352
      expect(computePadmePaddedLength(100_000)).toBe(100_352);

      // Büyük dosyalar için ek yük <= %12 ve monotonluk doğrulaması
      const testSizes = [
        4097,
        8191,
        16_385,
        65_537,
        250_000,
        1_048_577,
        10_000_000,
        104_857_600,
      ];
      let prevPadded = PADME_MIN_FLOOR;
      for (const size of testSizes) {
        const padded = computePadmePaddedLength(size);
        expect(padded).toBeGreaterThanOrEqual(size);
        expect(padded).toBeGreaterThanOrEqual(prevPadded);
        const overheadRatio = (padded - size) / size;
        expect(overheadRatio).toBeLessThanOrEqual(0.12);
        prevPadded = padded;
      }

      expectKilitDocErrorSync(
        () => computePadmePaddedLength(-1),
        'INVALID_FORMAT',
      );
      expectKilitDocErrorSync(
        () => computePadmePaddedLength(12.5),
        'INVALID_FORMAT',
      );
    });

    it('padPayloadBytes + unpadPayloadBytes farklı boyutlar için tam bayt geri dönüşü ve rastgele dolgu sağlar', () => {
      for (const size of [0, 1, 73, 4096, 4097, 9000]) {
        const original = Buffer.alloc(size);
        for (let i = 0; i < size; i += 1) {
          original[i] = (i * 31 + 7) & 0xff;
        }

        const paddedA = padPayloadBytes(original);
        const paddedB = padPayloadBytes(original);
        const expectedLen = computePadmePaddedLength(size);

        expect(paddedA.byteLength).toBe(expectedLen);
        expect(paddedB.byteLength).toBe(expectedLen);

        if (expectedLen - size >= 16) {
          // CSPRNG dolgu kuyruğu iki çağrı arasında farklı olmalı
          expect(
            paddedA.subarray(size).equals(paddedB.subarray(size)),
          ).toBe(false);
        }

        const restored = unpadPayloadBytes(paddedA, size);
        expect(restored.equals(original)).toBe(true);
        zeroize(paddedA, paddedB, restored);
      }

      expectKilitDocErrorSync(
        () => unpadPayloadBytes(Buffer.alloc(32), 64),
        'INTEGRITY_MISMATCH',
      );
      expectKilitDocErrorSync(
        () => unpadPayloadBytes(Buffer.alloc(32), -5),
        'CORRUPTED_CONTAINER',
      );
    });

    it('.kdoc v2 enablePadding ile farklı boyutlu küçük belgeler aynı kapsayıcı boyutunu üretir', async () => {
      const keyBuf = stringToSensitiveBuffer(generateAccessKey().key);
      const docSmall = Buffer.from('Kısa not', 'utf8');
      const docMedium = Buffer.alloc(2100, 0x42);

      try {
        const sealedSmall = await sealKdoc(
          docSmall,
          { originalName: 'a.txt', extension: '.txt', mimeType: 'text/plain' },
          keyBuf,
          { enablePadding: true, kdfParams: FAST_KDF },
        );
        const sealedMedium = await sealKdoc(
          docMedium,
          {
            originalName: 'cok_uzun_gizli_sozlesme_dosya_adi_2026.txt',
            extension: '.txt',
            mimeType: 'text/plain',
          },
          keyBuf,
          { enablePadding: true, kdfParams: FAST_KDF },
        );

        expect(sealedSmall.header.version).toBe(KDOC_VERSION_2);
        expect((sealedSmall.header.flags & KDOC_FLAG_PADDED) !== 0).toBe(true);
        expect(sealedSmall.container.byteLength).toBe(
          sealedMedium.container.byteLength,
        );
        expect(sealedSmall.container.byteLength).toBe(
          KDOC_HEADER_SIZE + PADME_MIN_FLOOR + AES_GCM_AUTH_TAG_LENGTH,
        );

        const openedSmall = await openKdoc(sealedSmall.container, keyBuf);
        const openedMedium = await openKdoc(sealedMedium.container, keyBuf);
        expect(openedSmall.plaintext.equals(docSmall)).toBe(true);
        expect(openedMedium.plaintext.equals(docMedium)).toBe(true);
        expect(openedSmall.metadata.size).toBe(docSmall.byteLength);
        expect(openedMedium.metadata.size).toBe(docMedium.byteLength);
        zeroize(openedSmall.plaintext, openedMedium.plaintext);
      } finally {
        zeroize(keyBuf);
      }
    });
  });

  describe('2. Çift Kaskad AEAD (AES-256-GCM + ChaCha20-Poly1305) ve HKDF-SHA-512', () => {
    it('HKDF-SHA-512 alan ayrıştırması deterministik ve bağımsız alt anahtarlar üretir', () => {
      const master = generateKeyfileBytes(32);
      const salt = generateSalt();

      const k1 = deriveSubkeysHkdfSha512(master, salt, 'domain-1', 32);
      const k1Repeat = deriveSubkeysHkdfSha512(master, salt, 'domain-1', 32);
      const k2 = deriveSubkeysHkdfSha512(master, salt, 'domain-2', 32);
      const n1 = deriveSubkeysHkdfSha512(master, salt, 'nonce-domain', 12);

      try {
        expect(k1.byteLength).toBe(32);
        expect(n1.byteLength).toBe(12);
        expect(k1.equals(k1Repeat)).toBe(true);
        expect(k1.equals(k2)).toBe(false);
      } finally {
        zeroize(master, k1, k1Repeat, k2, n1);
      }
    });

    it('encryptCascadeAesChaCha + decryptCascadeAesChaCha tam döngü ve tüm 1-bit tahrifatları reddeder', () => {
      const masterKey = generateKeyfileBytes(32);
      const wrongKey = Buffer.from(masterKey);
      wrongKey[0] = (wrongKey[0] ?? 0) ^ 0x01;
      const salt = generateSalt();
      const nonce = generateNonce();
      const aad = Buffer.from('KDOC-V2-CASCADE-AAD-HEADER-TEST', 'utf8');
      const plaintext = Buffer.from(
        'Çift katmanlı AEAD (AES-256-GCM iç + ChaCha20-Poly1305 dış) gizli içerik',
        'utf8',
      );

      try {
        const enc = encryptCascadeAesChaCha(
          plaintext,
          masterKey,
          salt,
          nonce,
          aad,
        );
        expect(enc.ciphertext.byteLength).toBe(
          plaintext.byteLength + AES_GCM_AUTH_TAG_LENGTH,
        );
        expect(enc.authTag.byteLength).toBe(16);

        const dec = decryptCascadeAesChaCha(
          enc.ciphertext,
          masterKey,
          salt,
          nonce,
          enc.authTag,
          aad,
        );
        expect(dec.equals(plaintext)).toBe(true);
        zeroize(dec);

        // 1-bit dış tag flip
        const flippedOuterTag = Buffer.from(enc.authTag);
        flippedOuterTag[15] = (flippedOuterTag[15] ?? 0) ^ 0x01;
        expectKilitDocErrorSync(
          () =>
            decryptCascadeAesChaCha(
              enc.ciphertext,
              masterKey,
              salt,
              nonce,
              flippedOuterTag,
              aad,
            ),
          'AUTH_FAILED',
        );

        // 1-bit iç ciphertext flip
        const flippedCipher = Buffer.from(enc.ciphertext);
        flippedCipher[0] = (flippedCipher[0] ?? 0) ^ 0x40;
        expectKilitDocErrorSync(
          () =>
            decryptCascadeAesChaCha(
              flippedCipher,
              masterKey,
              salt,
              nonce,
              enc.authTag,
              aad,
            ),
          'AUTH_FAILED',
        );

        // 1-bit AAD flip
        const flippedAad = Buffer.from(aad);
        flippedAad[3] = (flippedAad[3] ?? 0) ^ 0x08;
        expectKilitDocErrorSync(
          () =>
            decryptCascadeAesChaCha(
              enc.ciphertext,
              masterKey,
              salt,
              nonce,
              enc.authTag,
              flippedAad,
            ),
          'AUTH_FAILED',
        );

        // Yanlış anahtar reddi
        expectKilitDocErrorSync(
          () =>
            decryptCascadeAesChaCha(
              enc.ciphertext,
              wrongKey,
              salt,
              nonce,
              enc.authTag,
              aad,
            ),
          'AUTH_FAILED',
        );
      } finally {
        zeroize(masterKey, wrongKey);
      }
    });

    it('.kdoc v2 cascade-aes-chacha kapsayıcısı tam döngü ve tahrifat matrisinden geçer', async () => {
      const keyStr = generateAccessKey().key;
      const keyBuf = stringToSensitiveBuffer(keyStr);
      const wrongKeyBuf = stringToSensitiveBuffer(
        (keyStr[0] === 'X' ? 'Y' : 'X') + keyStr.slice(1),
      );
      const doc = Buffer.from('%PDF-1.7\n%Kaskad v2 gizli belge\n', 'utf8');

      try {
        const sealed = await sealKdoc(
          doc,
          {
            originalName: 'kaskad-belge.pdf',
            extension: '.pdf',
            mimeType: 'application/pdf',
          },
          keyBuf,
          {
            cipherMode: 'cascade-aes-chacha',
            enablePadding: true,
            kdfParams: FAST_KDF,
          },
        );

        expect(sealed.header.version).toBe(KDOC_VERSION_2);
        expect(sealed.header.cipherId).toBe(KDOC_CIPHER_CASCADE_AES_CHACHA);

        const opened = await openKdoc(sealed.container, keyBuf);
        expect(opened.plaintext.equals(doc)).toBe(true);
        zeroize(opened.plaintext);

        // 1-bit dış tag flip
        const badTag = Buffer.from(sealed.container);
        badTag[badTag.byteLength - 1] =
          (badTag[badTag.byteLength - 1] ?? 0) ^ 0x01;
        await expectKilitDocErrorAsync(
          openKdoc(badTag, keyBuf),
          'AUTH_FAILED',
        );

        // 1-bit iç ciphertext flip
        const badCipher = Buffer.from(sealed.container);
        badCipher[KDOC_HEADER_SIZE + 10] =
          (badCipher[KDOC_HEADER_SIZE + 10] ?? 0) ^ 0x02;
        await expectKilitDocErrorAsync(
          openKdoc(badCipher, keyBuf),
          'AUTH_FAILED',
        );

        // 1-bit AAD flip (salt ofseti 22)
        const badAad = Buffer.from(sealed.container);
        badAad[22] = (badAad[22] ?? 0) ^ 0x10;
        await expectKilitDocErrorAsync(
          openKdoc(badAad, keyBuf),
          'AUTH_FAILED',
        );

        // Yanlış anahtar
        await expectKilitDocErrorAsync(
          openKdoc(sealed.container, wrongKeyBuf),
          'AUTH_FAILED',
        );
      } finally {
        zeroize(keyBuf, wrongKeyBuf);
      }
    });

    it('saf TypeScript RFC 8439 ChaCha20-Poly1305 yedeği IETF RFC 8439 §2.8.2 test vektörü ve OpenSSL ile bit-bazında birebir eşleşir', () => {
      const rfcKey = Buffer.from(
        '808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f',
        'hex',
      );
      const rfcNonce = Buffer.from('070000004041424344454647', 'hex');
      const rfcAad = Buffer.from('50515253c0c1c2c3c4c5c6c7', 'hex');
      const rfcPlaintext = Buffer.from(
        "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.",
        'utf8',
      );
      const expectedCiphertextHex =
        'd31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6' +
        '3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36' +
        '92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc' +
        '3ff4def08e4b7a9de576d26586cec64b6116';
      const expectedTagHex = '1ae10b594f09e26a7e902ecbd0600691';

      const rfcEncrypted = rfc8439EncryptChaCha20Poly1305(
        rfcKey,
        rfcNonce,
        rfcPlaintext,
        rfcAad,
      );
      expect(rfcEncrypted.ciphertext.toString('hex')).toBe(expectedCiphertextHex);
      expect(rfcEncrypted.authTag.toString('hex')).toBe(expectedTagHex);

      // Node.js OpenSSL ile bit-bazında çapraz uyumluluk
      const opensslCipher = crypto.createCipheriv(
        'chacha20-poly1305',
        rfcKey,
        rfcNonce,
        { authTagLength: 16 },
      );
      opensslCipher.setAAD(rfcAad, { plaintextLength: rfcPlaintext.byteLength });
      const opensslCt = Buffer.concat([
        opensslCipher.update(rfcPlaintext),
        opensslCipher.final(),
      ]);
      const opensslTag = opensslCipher.getAuthTag();
      expect(rfcEncrypted.ciphertext.equals(opensslCt)).toBe(true);
      expect(rfcEncrypted.authTag.equals(opensslTag)).toBe(true);

      const decrypted = rfc8439DecryptChaCha20Poly1305(
        rfcKey,
        rfcNonce,
        opensslCt,
        opensslTag,
        rfcAad,
      );
      expect(decrypted.equals(rfcPlaintext)).toBe(true);

      const badTag = Buffer.from(opensslTag);
      badTag[0] = (badTag[0] ?? 0) ^ 0x01;
      expect(() =>
        rfc8439DecryptChaCha20Poly1305(
          rfcKey,
          rfcNonce,
          opensslCt,
          badTag,
          rfcAad,
        ),
      ).toThrow();
    });
  });

  describe('3. Keyfile 2FA Bağlama ve Dosya Okuma (readKeyfileBytes)', () => {
    it('doğru keyfile ile açılır; keyfile eksikse KEYFILE_REQUIRED; 1-bayt farklı keyfile ise AUTH_FAILED fırlatır', async () => {
      const keyBuf = stringToSensitiveBuffer(generateAccessKey().key);
      const keyfile = generateKeyfileBytes(64);
      const wrongKeyfile = Buffer.from(keyfile);
      wrongKeyfile[31] = (wrongKeyfile[31] ?? 0) ^ 0x01;
      const doc = Buffer.from('2FA Keyfile korumalı kritik kayıt', 'utf8');

      try {
        const combined1 = combinePasswordWithKeyfile(keyBuf, keyfile);
        const combined2 = combinePasswordWithKeyfile(keyBuf, keyfile);
        const combinedWrong = combinePasswordWithKeyfile(keyBuf, wrongKeyfile);
        expect(combined1.byteLength).toBe(64);
        expect(combined1.equals(combined2)).toBe(true);
        expect(combined1.equals(combinedWrong)).toBe(false);
        zeroize(combined1, combined2, combinedWrong);

        const sealed = await sealKdoc(
          doc,
          {
            originalName: 'gizli-2fa.txt',
            extension: '.txt',
            mimeType: 'text/plain',
          },
          keyBuf,
          {
            cipherMode: 'cascade-aes-chacha',
            enablePadding: true,
            keyfileBytes: keyfile,
            kdfParams: FAST_KDF,
          },
        );

        expect(sealed.header.version).toBe(KDOC_VERSION_2);
        expect((sealed.header.flags & KDOC_FLAG_KEYFILE) !== 0).toBe(true);

        // Keyfile verilmeden açma -> KEYFILE_REQUIRED
        await expectKilitDocErrorAsync(
          openKdoc(sealed.container, keyBuf),
          'KEYFILE_REQUIRED',
        );

        // 1-bayt farklı keyfile -> AUTH_FAILED
        await expectKilitDocErrorAsync(
          openKdoc(sealed.container, keyBuf, { keyfileBytes: wrongKeyfile }),
          'AUTH_FAILED',
        );

        // Doğru anahtar + doğru keyfile -> başarılı
        const opened = await openKdoc(sealed.container, keyBuf, {
          keyfileBytes: keyfile,
        });
        expect(opened.plaintext.equals(doc)).toBe(true);
        zeroize(opened.plaintext);
      } finally {
        zeroize(keyBuf, keyfile, wrongKeyfile);
      }
    });

    it('readKeyfileBytes düzenli keyfile dosyasını okur ve boş dosyayı EMPTY_FILE ile reddeder', async () => {
      tempDir = await fs.mkdtemp(path.join(os.tmpdir(), 'kilitdoc-keyfile-'));
      const validPath = path.join(tempDir, 'ikinci-faktor.key');
      const emptyPath = path.join(tempDir, 'bos.key');
      const rawKeyfile = generateKeyfileBytes(64);

      try {
        await fs.writeFile(validPath, rawKeyfile);
        await fs.writeFile(emptyPath, Buffer.alloc(0));

        const readBuf = await readKeyfileBytes(validPath);
        expect(readBuf.equals(rawKeyfile)).toBe(true);
        zeroize(readBuf);

        await expectKilitDocErrorAsync(
          readKeyfileBytes(emptyPath),
          'EMPTY_FILE',
        );
      } finally {
        zeroize(rawKeyfile);
      }
    });
  });

  describe('4. Argon2id Profilleri ve inspectKdocContainer Doğrulaması', () => {
    it('ARGON2ID_PROFILES ve resolveSecurityProfileFromParams doğru profil eşleştirmesi yapar', () => {
      expect(ARGON2ID_PROFILES.standard).toEqual({
        memoryKiB: 65536,
        iterations: 3,
        parallelism: 1,
        dkLen: 32,
      });
      expect(ARGON2ID_PROFILES.high).toEqual({
        memoryKiB: 131072,
        iterations: 3,
        parallelism: 1,
        dkLen: 32,
      });
      expect(ARGON2ID_PROFILES.paranoid).toEqual({
        memoryKiB: 262144,
        iterations: 4,
        parallelism: 1,
        dkLen: 32,
      });

      expect(resolveSecurityProfileFromParams(65536, 3, 1)).toBe('standard');
      expect(resolveSecurityProfileFromParams(131072, 3, 1)).toBe('high');
      expect(resolveSecurityProfileFromParams(262144, 4, 1)).toBe('paranoid');
      expect(resolveSecurityProfileFromParams(4096, 2, 1)).toBe('custom');
    });

    it('inspectKdocContainer şifre çözmeden v1 ve v2 kapsayıcı niteliklerini doğru raporlar', async () => {
      const keyBuf = stringToSensitiveBuffer(generateAccessKey().key);
      const keyfile = generateKeyfileBytes(64);
      const doc = Buffer.from('Profil ve başlık inceleme testi', 'utf8');

      try {
        // v1 standard profil (AES-256-GCM, padding kapalı, keyfile yok)
        const v1Standard = await sealKdoc(
          doc,
          { originalName: 'v1.txt', extension: '.txt', mimeType: 'text/plain' },
          keyBuf,
          { securityProfile: 'standard' },
        );
        const inspectV1 = inspectKdocContainer(v1Standard.container);
        expect(inspectV1).toEqual({
          version: KDOC_VERSION_1,
          cipherMode: 'aes-256-gcm',
          securityProfile: 'standard',
          memoryKiB: 65536,
          iterations: 3,
          parallelism: 1,
          requiresKeyfile: false,
          isPadded: false,
          totalSize: v1Standard.container.byteLength,
        });

        // v2 high profil (Cascade + PADME + Keyfile)
        const v2High = await sealKdoc(
          doc,
          { originalName: 'v2-high.txt', extension: '.txt', mimeType: 'text/plain' },
          keyBuf,
          {
            securityProfile: 'high',
            cipherMode: 'cascade-aes-chacha',
            enablePadding: true,
            keyfileBytes: keyfile,
          },
        );
        const inspectV2High = inspectKdocContainer(v2High.container);
        expect(inspectV2High).toEqual({
          version: KDOC_VERSION_2,
          cipherMode: 'cascade-aes-chacha',
          securityProfile: 'high',
          memoryKiB: 131072,
          iterations: 3,
          parallelism: 1,
          requiresKeyfile: true,
          isPadded: true,
          totalSize: v2High.container.byteLength,
        });

        // v2 paranoid profil (AES-256-GCM + PADME)
        const v2Paranoid = await sealKdoc(
          doc,
          { originalName: 'v2-paranoid.txt', extension: '.txt', mimeType: 'text/plain' },
          keyBuf,
          {
            securityProfile: 'paranoid',
            cipherMode: 'aes-256-gcm',
            enablePadding: true,
          },
        );
        expect(v2Paranoid.header.cipherId).toBe(KDOC_CIPHER_AES_256_GCM);
        const inspectV2Paranoid = inspectKdocContainer(v2Paranoid.container);
        expect(inspectV2Paranoid).toEqual({
          version: KDOC_VERSION_2,
          cipherMode: 'aes-256-gcm',
          securityProfile: 'paranoid',
          memoryKiB: 262144,
          iterations: 4,
          parallelism: 1,
          requiresKeyfile: false,
          isPadded: true,
          totalSize: v2Paranoid.container.byteLength,
        });

        // Açık kdfParams verilirse securityProfile'ı ezer -> 'custom'
        const v2CustomOverride = await sealKdoc(
          doc,
          { originalName: 'custom.txt', extension: '.txt', mimeType: 'text/plain' },
          keyBuf,
          {
            securityProfile: 'paranoid',
            kdfParams: FAST_KDF,
            enablePadding: true,
          },
        );
        const inspectCustom = inspectKdocContainer(v2CustomOverride.container);
        expect(inspectCustom.securityProfile).toBe('custom');
        expect(inspectCustom.memoryKiB).toBe(1024);
        expect(inspectCustom.iterations).toBe(1);
      } finally {
        zeroize(keyBuf, keyfile);
      }
    }, 15_000);
  });

  describe('5. Canlı Kriptografi Öz-Denetim Motoru (src/core/selfTest.ts)', () => {
    it('runCryptoSelfTest() 6 canlı kontrolün tamamını passed=true olarak tamamlar', async () => {
      const report = await runCryptoSelfTest();

      expect(report.passed).toBe(true);
      expect(report.checks).toHaveLength(6);
      expect(report.totalDurationMs).toBeGreaterThanOrEqual(0);
      expect(report.timestamp.length).toBeGreaterThan(0);

      for (const check of report.checks) {
        expect(check.passed, `${check.id}: ${check.detail}`).toBe(true);
        expect(check.name.length).toBeGreaterThan(0);
        expect(check.detail.length).toBeGreaterThan(0);
        expect(check.durationMs).toBeGreaterThanOrEqual(0);
      }
    });
  });

  describe('6. Saf TypeScript ISO/IEC 18004 QR Matrisi (src/core/qrMatrix.ts)', () => {
    it('16, 20 ve 32 karakterlik anahtarlar için doğru sürüm, 3 bulucu deseni, zamanlama ve koyu modül üretir', () => {
      const samples: ReadonlyArray<{
        readonly text: string;
        readonly expectedVersion: number;
        readonly expectedSize: number;
      }> = [
        { text: 'KILITDOC-V2', expectedVersion: 1, expectedSize: 21 },
        { text: generateAccessKey({ length: 16 }).key, expectedVersion: 2, expectedSize: 25 },
        { text: generateAccessKey({ length: 20 }).key, expectedVersion: 2, expectedSize: 25 },
        { text: generateAccessKey({ length: 32 }).key, expectedVersion: 3, expectedSize: 29 },
        { text: 'A'.repeat(50), expectedVersion: 4, expectedSize: 33 },
        { text: 'B'.repeat(78), expectedVersion: 5, expectedSize: 37 },
      ];

      for (const sample of samples) {
        const qr = generateQrMatrix(sample.text);
        expect(qr.version).toBe(sample.expectedVersion);
        expect(qr.size).toBe(sample.expectedSize);
        expect(qr.modules).toHaveLength(sample.expectedSize);

        for (const row of qr.modules) {
          expect(row).toHaveLength(sample.expectedSize);
        }

        // 3 adet 7x7 Finder Pattern doğrulaması
        assertFinderPatternAt(qr.modules, 0, 0);
        assertFinderPatternAt(qr.modules, 0, qr.size - 7);
        assertFinderPatternAt(qr.modules, qr.size - 7, 0);

        // Timing Pattern doğrulaması (satır 6 ve sütun 6)
        for (let i = 8; i <= qr.size - 9; i += 1) {
          expect(qr.modules[6]?.[i]).toBe(i % 2 === 0);
          expect(qr.modules[i]?.[6]).toBe(i % 2 === 0);
        }

        // Sabit koyu modül: (size - 8, 8)
        expect(qr.modules[qr.size - 8]?.[8]).toBe(true);

        // İki format bilgisi kopyasının birbirinin aynısı olduğunu doğrula
        for (let i = 0; i <= 5; i += 1) {
          expect(qr.modules[i]?.[8]).toBe(qr.modules[8]?.[qr.size - 1 - i]);
        }
        expect(qr.modules[7]?.[8]).toBe(qr.modules[8]?.[qr.size - 7]);
        expect(qr.modules[8]?.[8]).toBe(qr.modules[8]?.[qr.size - 8]);
        expect(qr.modules[8]?.[7]).toBe(qr.modules[qr.size - 7]?.[8]);
        for (let i = 9; i < 15; i += 1) {
          expect(qr.modules[8]?.[14 - i]).toBe(qr.modules[qr.size - 15 + i]?.[8]);
        }
      }

      // Boş veya >84 bayt girdi reddedilmeli
      expect(() => generateQrMatrix('')).toThrow(RangeError);
      expect(() => generateQrMatrix('Z'.repeat(85))).toThrow(RangeError);
    });

    it('qrMatrix.ts sıfır Node.js API bağımlılığı içerir (UI uyumluluğu)', async () => {
      const qrSource = await fs.readFile(
        path.resolve(process.cwd(), 'src/core/qrMatrix.ts'),
        'utf8',
      );
      expect(qrSource).not.toMatch(/from\s+['"]node:/);
      expect(qrSource).not.toMatch(/\bBuffer\b/);
      expect(qrSource).not.toMatch(/\bprocess\b/);
    });
  });
});
