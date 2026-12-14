import fs from 'node:fs';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import {
  AES_GCM_AUTH_TAG_LENGTH,
  AES_GCM_NONCE_LENGTH,
  ALPHABET_PROFILES,
  ARGON2ID_DEFAULT_ITERATIONS,
  ARGON2ID_DEFAULT_MEMORY_KIB,
  ARGON2ID_DEFAULT_PARALLELISM,
  ARGON2ID_DERIVED_KEY_LENGTH,
  ARGON2ID_LIMITS,
  ARGON2ID_SALT_LENGTH,
  KDOC_CIPHER_AES_256_GCM,
  KDOC_HEADER_SIZE,
  KDOC_KDF_ARGON2ID,
  KDOC_MAGIC_BYTES,
  KDOC_VERSION_1,
  KilitDocError,
  calculateEntropyBits,
  computeSha256Hex,
  constantTimeEqual,
  constantTimeSha256HexEqual,
  decryptAes256Gcm,
  deriveKeyArgon2id,
  encodeKdocHeader,
  encryptAes256Gcm,
  generateAccessKey,
  generateNonce,
  generateSalt,
  isKilitDocError,
  openKdoc,
  parseKdocHeader,
  sealKdoc,
  stringToSensitiveBuffer,
  withZeroized,
  withZeroizedSync,
  zeroize,
  type AlphabetProfileId,
  type Argon2idParams,
  type KilitDocErrorCode,
} from '../src/core/index.js';

const FAST_TEST_KDF: Partial<Argon2idParams> = {
  memoryKiB: 1024,
  iterations: 1,
  parallelism: 1,
};

async function expectKilitDocErrorAsync(
  promise: Promise<unknown>,
  expectedCode: KilitDocErrorCode,
): Promise<KilitDocError> {
  try {
    await promise;
  } catch (err) {
    expect(isKilitDocError(err)).toBe(true);
    if (isKilitDocError(err)) {
      expect(err.code).toBe(expectedCode);
      return err;
    }
  }
  throw new Error(`Beklenen KilitDocError(${expectedCode}) fırlatılmadı.`);
}

function expectKilitDocErrorSync(
  fn: () => unknown,
  expectedCode: KilitDocErrorCode,
): KilitDocError {
  try {
    fn();
  } catch (err) {
    expect(isKilitDocError(err)).toBe(true);
    if (isKilitDocError(err)) {
      expect(err.code).toBe(expectedCode);
      return err;
    }
  }
  throw new Error(`Beklenen KilitDocError(${expectedCode}) fırlatılmadı.`);
}

describe('Faz 2 — Bellek Temizleme (src/core/memory.ts)', () => {
  it('zeroize hem Buffer hem Uint8Array tamponlarını sıfırlar ve dilim dışına taşmaz', () => {
    const backing = new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8]);
    const slice = backing.subarray(2, 6);
    const buf = Buffer.from('gizli-anahtar', 'utf8');

    zeroize(slice, buf, null, undefined);

    expect(Array.from(slice)).toEqual([0, 0, 0, 0]);
    expect(Array.from(backing)).toEqual([1, 2, 0, 0, 0, 0, 7, 8]);
    expect(buf.every((b) => b === 0)).toBe(true);
  });

  it('withZeroized başarı ve hata durumlarında tamponu mutlaka sıfırlar', async () => {
    const okBuf = stringToSensitiveBuffer('ÇokGizliTürkçeAnahtar2026');
    const len = await withZeroized(okBuf, async (b) => b.byteLength);
    expect(len).toBeGreaterThan(20);
    expect(okBuf.every((b) => b === 0)).toBe(true);

    const failBuf = stringToSensitiveBuffer('HataAnindaSifirlanmali');
    await expect(
      withZeroized(failBuf, async () => {
        throw new Error('test-failure');
      }),
    ).rejects.toThrow('test-failure');
    expect(failBuf.every((b) => b === 0)).toBe(true);
  });

  it('withZeroizedSync senkron hata fırlatılsa bile tamponu sıfırlar', () => {
    const syncBuf = stringToSensitiveBuffer('SenkronGizli');
    expect(() =>
      withZeroizedSync(syncBuf, () => {
        throw new Error('sync-failure');
      }),
    ).toThrow('sync-failure');
    expect(syncBuf.every((b) => b === 0)).toBe(true);
  });
});

describe('Faz 2 — CSPRNG Anahtar Üreteci ve Entropi (src/core/keygen.ts)', () => {
  it('4 alfabe profili PROJE_MAKALESI.md Bölüm 3.3.1 boyut ve entropi değerleriyle birebir uyumludur', () => {
    const expected: ReadonlyArray<
      readonly [AlphabetProfileId, number, number]
    > = [
      ['readable-safe', 67, 121.32],
      ['alphanumeric', 62, 119.08],
      ['extended-safe', 72, 123.4],
      ['full-symbol', 78, 125.71],
    ];

    for (const [profileId, expectedSize, expectedEntropy20] of expected) {
      const profile = ALPHABET_PROFILES[profileId];
      expect(profile.size).toBe(expectedSize);
      expect(new Set(profile.chars).size).toBe(expectedSize);

      const entropy = calculateEntropyBits(20, profileId);
      expect(entropy.alphabetSize).toBe(expectedSize);
      expect(entropy.entropyBits).toBeCloseTo(expectedEntropy20, 2);
      expect(entropy.entropyBits).toBeGreaterThan(100);
    }
  });

  it('varsayılan readable-safe profili 20 karakter, >=121 bit entropi üretir ve 0/O/1/l/I karakterlerini dışlar', () => {
    const ambiguous = /[0O1lI]/;
    const allowedSet = new Set(ALPHABET_PROFILES['readable-safe'].chars);

    for (let i = 0; i < 300; i += 1) {
      const generated = generateAccessKey();
      expect(generated.length).toBe(20);
      expect(generated.key.length).toBe(20);
      expect(generated.profile).toBe('readable-safe');
      expect(generated.alphabetSize).toBe(67);
      expect(generated.entropyBits).toBeGreaterThan(121);
      expect(ambiguous.test(generated.key)).toBe(false);
      for (const ch of generated.key) {
        expect(allowedSet.has(ch)).toBe(true);
      }
    }
  });

  it('uzunluk sınırlarını (16 <= length <= 32) ve geçersiz profilleri sıkı biçimde doğrular', () => {
    expect(generateAccessKey({ length: 16 }).key.length).toBe(16);
    expect(generateAccessKey({ length: 32 }).key.length).toBe(32);

    expectKilitDocErrorSync(
      () => generateAccessKey({ length: 15 }),
      'INVALID_KEY_POLICY',
    );
    expectKilitDocErrorSync(
      () => generateAccessKey({ length: 0 }),
      'INVALID_KEY_POLICY',
    );
    expectKilitDocErrorSync(
      () => generateAccessKey({ length: 33 }),
      'INVALID_KEY_POLICY',
    );
    expectKilitDocErrorSync(
      () => generateAccessKey({ length: 20.5 }),
      'INVALID_KEY_POLICY',
    );
    expectKilitDocErrorSync(
      () =>
        generateAccessKey({
          profile: 'toString' as unknown as AlphabetProfileId,
        }),
      'INVALID_KEY_POLICY',
    );
  });

  it('1000 örnekte benzersiz anahtarlar üretir', () => {
    const keys = new Set<string>();
    for (let i = 0; i < 1000; i += 1) {
      keys.add(generateAccessKey().key);
    }
    expect(keys.size).toBe(1000);
  });
});

describe('Faz 2 — Asenkron Argon2id KDF (src/core/kdf.ts)', () => {
  it('varsayılan RFC 9106 maliyetleriyle deterministik 256-bit anahtar türetir', async () => {
    expect(ARGON2ID_DEFAULT_MEMORY_KIB).toBe(65536);
    expect(ARGON2ID_DEFAULT_ITERATIONS).toBe(3);
    expect(ARGON2ID_DEFAULT_PARALLELISM).toBe(1);
    expect(ARGON2ID_DERIVED_KEY_LENGTH).toBe(32);
    expect(ARGON2ID_SALT_LENGTH).toBe(16);

    const password = stringToSensitiveBuffer('KilitDocTestKey!2026');
    const salt = Buffer.from('0102030405060708090a0b0c0d0e0f10', 'hex');

    try {
      const dk1 = await deriveKeyArgon2id(password, salt);
      const dk2 = await deriveKeyArgon2id(password, salt);
      expect(dk1.byteLength).toBe(32);
      expect(dk1.equals(dk2)).toBe(true);
      // RFC 9106 & @noble/hashes cross-verified vector:
      expect(dk1.toString('hex')).toBe(
        'deb3935756538bacc95285e8bb5c5ec9667b9efc552ce29e0ec40df5e03ab771',
      );

      const otherSalt = generateSalt();
      const dkOther = await deriveKeyArgon2id(password, otherSalt, FAST_TEST_KDF);
      expect(dkOther.equals(dk1)).toBe(false);

      zeroize(dk1, dk2, dkOther);
    } finally {
      zeroize(password);
    }
  });

  it('aşırı bellek/iterasyon/paralellik DoS parametrelerini ve geçersiz tuzları reddeder', async () => {
    const password = stringToSensitiveBuffer('ValidLengthKey!2026');
    const salt = generateSalt();

    try {
      await expectKilitDocErrorAsync(
        deriveKeyArgon2id(password, salt, {
          memoryKiB: ARGON2ID_LIMITS.maxMemoryKiB + 1,
        }),
        'INVALID_KDF_PARAMS',
      );
      await expectKilitDocErrorAsync(
        deriveKeyArgon2id(password, salt, {
          iterations: ARGON2ID_LIMITS.maxIterations + 1,
        }),
        'INVALID_KDF_PARAMS',
      );
      await expectKilitDocErrorAsync(
        deriveKeyArgon2id(password, salt, {
          parallelism: ARGON2ID_LIMITS.maxParallelism + 1,
        }),
        'INVALID_KDF_PARAMS',
      );
      await expectKilitDocErrorAsync(
        deriveKeyArgon2id(password, Buffer.alloc(8), FAST_TEST_KDF),
        'INVALID_KDF_PARAMS',
      );
      await expectKilitDocErrorAsync(
        deriveKeyArgon2id(Buffer.alloc(0), salt, FAST_TEST_KDF),
        'INVALID_KDF_PARAMS',
      );
    } finally {
      zeroize(password);
    }
  });
});

describe('Faz 2 — AES-256-GCM AEAD ve Sabit Zamanlı Yardımcılar (src/core/cipher.ts)', () => {
  it('AAD bağlamalı şifreleme/çözme yapar ve 1-bit tahrifatı reddeder', () => {
    const key = Buffer.alloc(32, 0xab);
    const aad = Buffer.from('KDOC-AAD-HEADER-TEST', 'utf8');
    const plaintext = Buffer.from('Hassas belge içeriği 1234567890', 'utf8');

    try {
      const { nonce, ciphertext, authTag } = encryptAes256Gcm(
        key,
        plaintext,
        aad,
      );
      expect(nonce.byteLength).toBe(AES_GCM_NONCE_LENGTH);
      expect(authTag.byteLength).toBe(AES_GCM_AUTH_TAG_LENGTH);
      expect(ciphertext.equals(plaintext)).toBe(false);

      const decrypted = decryptAes256Gcm(key, nonce, ciphertext, authTag, aad);
      expect(decrypted.equals(plaintext)).toBe(true);
      zeroize(decrypted);

      // 1-bit AAD flip
      const tamperedAad = Buffer.from(aad);
      tamperedAad[0] = (tamperedAad[0] ?? 0) ^ 0x01;
      expectKilitDocErrorSync(
        () => decryptAes256Gcm(key, nonce, ciphertext, authTag, tamperedAad),
        'AUTH_FAILED',
      );

      // 1-bit ciphertext flip
      const tamperedCipher = Buffer.from(ciphertext);
      tamperedCipher[0] = (tamperedCipher[0] ?? 0) ^ 0x80;
      expectKilitDocErrorSync(
        () => decryptAes256Gcm(key, nonce, tamperedCipher, authTag, aad),
        'AUTH_FAILED',
      );

      // 1-bit auth tag flip
      const tamperedTag = Buffer.from(authTag);
      tamperedTag[15] = (tamperedTag[15] ?? 0) ^ 0x01;
      expectKilitDocErrorSync(
        () => decryptAes256Gcm(key, nonce, ciphertext, tamperedTag, aad),
        'AUTH_FAILED',
      );

      // Wrong key
      const wrongKey = Buffer.from(key);
      wrongKey[0] = (wrongKey[0] ?? 0) ^ 0x01;
      expectKilitDocErrorSync(
        () => decryptAes256Gcm(wrongKey, nonce, ciphertext, authTag, aad),
        'AUTH_FAILED',
      );
      zeroize(wrongKey);
    } finally {
      zeroize(key);
    }
  });

  it('sabit zamanlı karşılaştırma yardımcıları doğru çalışır', () => {
    const digest = computeSha256Hex(Buffer.from('kilitdoc', 'utf8'));
    expect(constantTimeSha256HexEqual(digest, digest)).toBe(true);
    expect(constantTimeSha256HexEqual(digest, digest.toUpperCase())).toBe(true);

    const altered =
      (digest[0] === 'a' ? 'b' : 'a') + digest.slice(1);
    expect(constantTimeSha256HexEqual(digest, altered)).toBe(false);
    expect(constantTimeSha256HexEqual(digest, 'kisa')).toBe(false);
    expect(
      constantTimeEqual(Buffer.from([1, 2, 3]), Buffer.from([1, 2, 3])),
    ).toBe(true);
    expect(
      constantTimeEqual(Buffer.from([1, 2, 3]), Buffer.from([1, 2, 4])),
    ).toBe(false);
    expect(
      constantTimeEqual(Buffer.from([1, 2]), Buffer.from([1, 2, 3])),
    ).toBe(false);
  });
});

describe('Faz 2 — .kdoc Big-Endian Kapsayıcı (src/core/container.ts)', () => {
  it('54 baytlık Big-Endian başlık bayt haritası PROJE_MAKALESI.md Bölüm 3.4 ile birebir eşleşir ve tam döngü çalışır', async () => {
    const generated = generateAccessKey();
    const keyBuf = stringToSensitiveBuffer(generated.key);
    const originalDoc = Buffer.from(
      '%PDF-1.7\n%Gizli Kurumsal Rapor İçeriği — Bartın MYO 2026\n',
      'utf8',
    );
    const secretFileName = '2026_Maas_Bordrosu_Gizli.pdf';

    try {
      const sealed = await sealKdoc(
        originalDoc,
        {
          originalName: secretFileName,
          extension: '.pdf',
          mimeType: 'application/pdf',
        },
        keyBuf,
        { flags: 0x0003 },
      );

      const c = sealed.container;

      // Exact Big-Endian byte offset assertions (PROJE_MAKALESI.md §3.4)
      expect(c.subarray(0, 4).equals(KDOC_MAGIC_BYTES)).toBe(true);
      expect(c.subarray(0, 4).toString('ascii')).toBe('KDOC');
      expect(c.readUInt16BE(4)).toBe(KDOC_VERSION_1);
      expect(c.readUInt16BE(6)).toBe(0x0003);
      expect(c.readUInt8(8)).toBe(KDOC_KDF_ARGON2ID);
      expect(c.readUInt8(9)).toBe(KDOC_CIPHER_AES_256_GCM);
      expect(c.readUInt32BE(10)).toBe(ARGON2ID_DEFAULT_MEMORY_KIB);
      expect(c.readUInt16BE(14)).toBe(ARGON2ID_DEFAULT_ITERATIONS);
      expect(c.readUInt16BE(16)).toBe(ARGON2ID_DEFAULT_PARALLELISM);

      const saltInHeader = c.subarray(18, 34);
      const nonceInHeader = c.subarray(34, 46);
      const ciphertextLen = c.readBigUInt64BE(46);

      expect(saltInHeader.byteLength).toBe(16);
      expect(nonceInHeader.byteLength).toBe(12);
      expect(BigInt(c.byteLength)).toBe(
        BigInt(KDOC_HEADER_SIZE) + ciphertextLen + BigInt(AES_GCM_AUTH_TAG_LENGTH),
      );

      // Metadata privacy: original filename and plaintext MUST NOT appear in container
      expect(c.includes(Buffer.from(secretFileName, 'utf8'))).toBe(false);
      expect(c.includes(Buffer.from('Bartın MYO', 'utf8'))).toBe(false);
      expect(c.includes(Buffer.from(generated.key, 'utf8'))).toBe(false);

      // Parse header standalone
      const parsedHeader = parseKdocHeader(c);
      expect(parsedHeader.version).toBe(KDOC_VERSION_1);
      expect(parsedHeader.flags).toBe(0x0003);
      expect(parsedHeader.kdfMemoryKiB).toBe(65536);
      expect(parsedHeader.kdfIterations).toBe(3);
      expect(parsedHeader.kdfParallelism).toBe(1);
      expect(parsedHeader.salt.equals(saltInHeader)).toBe(true);
      expect(parsedHeader.nonce.equals(nonceInHeader)).toBe(true);
      expect(parsedHeader.ciphertextLength).toBe(ciphertextLen);

      // Open container and verify full integrity
      const opened = await openKdoc(c, keyBuf);
      expect(opened.plaintext.equals(originalDoc)).toBe(true);
      expect(opened.metadata.originalName).toBe(secretFileName);
      expect(opened.metadata.extension).toBe('.pdf');
      expect(opened.metadata.ext).toBe('.pdf');
      expect(opened.metadata.mimeType).toBe('application/pdf');
      expect(opened.metadata.size).toBe(originalDoc.byteLength);
      expect(opened.metadata.sha256).toBe(computeSha256Hex(originalDoc));
      expect(opened.metadata.createdAt.length).toBeGreaterThan(0);

      zeroize(opened.plaintext);
    } finally {
      zeroize(keyBuf);
    }
  });

  it('IND-CPA anlamsal güvenlik: aynı belge iki kez mühürlendiğinde farklı Salt, Nonce ve şifreli yük üretir', async () => {
    const keyBuf = stringToSensitiveBuffer(generateAccessKey().key);
    const doc = Buffer.from('Aynı belge içeriği testi', 'utf8');

    try {
      const first = await sealKdoc(
        doc,
        { originalName: 'not.txt', extension: '.txt', mimeType: 'text/plain' },
        keyBuf,
        { kdf: FAST_TEST_KDF },
      );
      const second = await sealKdoc(
        doc,
        { originalName: 'not.txt', extension: '.txt', mimeType: 'text/plain' },
        keyBuf,
        { kdf: FAST_TEST_KDF },
      );

      expect(first.header.salt.equals(second.header.salt)).toBe(false);
      expect(first.header.nonce.equals(second.header.nonce)).toBe(false);
      expect(first.container.equals(second.container)).toBe(false);

      const firstCipher = first.container.subarray(
        KDOC_HEADER_SIZE,
        first.container.byteLength - AES_GCM_AUTH_TAG_LENGTH,
      );
      const secondCipher = second.container.subarray(
        KDOC_HEADER_SIZE,
        second.container.byteLength - AES_GCM_AUTH_TAG_LENGTH,
      );
      expect(firstCipher.equals(secondCipher)).toBe(false);
    } finally {
      zeroize(keyBuf);
    }
  });

  it('yanlış anahtar (1 karakter fark), 1-bit AAD/ciphertext/tag tahrifatı ve kesik dosyaları reddeder', async () => {
    const keyStr = generateAccessKey().key;
    const keyBuf = stringToSensitiveBuffer(keyStr);
    const wrongChar = keyStr[0] === 'A' ? 'B' : 'A';
    const wrongKeyBuf = stringToSensitiveBuffer(wrongChar + keyStr.slice(1));
    const doc = Buffer.from('Çok gizli sözleşme metni', 'utf8');

    try {
      const { container } = await sealKdoc(
        doc,
        {
          originalName: 'sozlesme.docx',
          ext: '.docx',
          mimeType:
            'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
        },
        keyBuf,
        { kdf: FAST_TEST_KDF },
      );

      // 1-char wrong key
      await expectKilitDocErrorAsync(
        openKdoc(container, wrongKeyBuf),
        'AUTH_FAILED',
      );

      // 1-bit flip in AAD header (Flags byte at offset 7)
      const flippedHeader = Buffer.from(container);
      flippedHeader[7] = (flippedHeader[7] ?? 0) ^ 0x01;
      await expectKilitDocErrorAsync(
        openKdoc(flippedHeader, keyBuf),
        'AUTH_FAILED',
      );

      // 1-bit flip in AAD Salt (offset 20)
      const flippedSalt = Buffer.from(container);
      flippedSalt[20] = (flippedSalt[20] ?? 0) ^ 0x04;
      await expectKilitDocErrorAsync(
        openKdoc(flippedSalt, keyBuf),
        'AUTH_FAILED',
      );

      // 1-bit flip in ciphertext (offset 54)
      const flippedCipher = Buffer.from(container);
      flippedCipher[KDOC_HEADER_SIZE] =
        (flippedCipher[KDOC_HEADER_SIZE] ?? 0) ^ 0x01;
      await expectKilitDocErrorAsync(
        openKdoc(flippedCipher, keyBuf),
        'AUTH_FAILED',
      );

      // 1-bit flip in GCM Auth Tag (last byte)
      const flippedTag = Buffer.from(container);
      const lastIndex = flippedTag.byteLength - 1;
      flippedTag[lastIndex] = (flippedTag[lastIndex] ?? 0) ^ 0x80;
      await expectKilitDocErrorAsync(
        openKdoc(flippedTag, keyBuf),
        'AUTH_FAILED',
      );

      // Truncated container (missing last byte & shorter than header)
      await expectKilitDocErrorAsync(
        openKdoc(container.subarray(0, container.byteLength - 1), keyBuf),
        'CORRUPTED_CONTAINER',
      );
      await expectKilitDocErrorAsync(
        openKdoc(container.subarray(0, 32), keyBuf),
        'CORRUPTED_CONTAINER',
      );

      // Appended trailing byte
      const extended = Buffer.concat([container, Buffer.from([0x00])]);
      await expectKilitDocErrorAsync(
        openKdoc(extended, keyBuf),
        'CORRUPTED_CONTAINER',
      );

      // Invalid Magic Bytes
      const badMagic = Buffer.from(container);
      badMagic.write('FAKE', 0, 'ascii');
      await expectKilitDocErrorAsync(
        openKdoc(badMagic, keyBuf),
        'INVALID_FORMAT',
      );

      // Unsupported Version
      const badVersion = Buffer.from(container);
      badVersion.writeUInt16BE(0x0002, 4);
      await expectKilitDocErrorAsync(
        openKdoc(badVersion, keyBuf),
        'UNSUPPORTED_VERSION',
      );

      // Unsupported KDF / Cipher ID
      const badKdf = Buffer.from(container);
      badKdf.writeUInt8(0x02, 8);
      await expectKilitDocErrorAsync(
        openKdoc(badKdf, keyBuf),
        'UNSUPPORTED_ALGORITHM',
      );
      const badCipher = Buffer.from(container);
      badCipher.writeUInt8(0x02, 9);
      await expectKilitDocErrorAsync(
        openKdoc(badCipher, keyBuf),
        'UNSUPPORTED_ALGORITHM',
      );
    } finally {
      zeroize(keyBuf, wrongKeyBuf);
    }
  });

  it('kötü niyetli aşırı KDF bellek/iterasyon başlığını DoS korumasıyla anında reddeder', async () => {
    const keyBuf = stringToSensitiveBuffer(generateAccessKey().key);
    const { container } = await sealKdoc(
      Buffer.from('dos-test', 'utf8'),
      { originalName: 'dos.txt', extension: '.txt', mimeType: 'text/plain' },
      keyBuf,
      { kdf: FAST_TEST_KDF },
    );

    try {
      // Malicious 1 GiB (1048576 KiB) header
      const dosMemory = Buffer.from(container);
      dosMemory.writeUInt32BE(1048576, 10);

      const startMs = performance.now();
      await expectKilitDocErrorAsync(
        openKdoc(dosMemory, keyBuf),
        'CORRUPTED_CONTAINER',
      );
      const elapsedMs = performance.now() - startMs;
      // Must fail during header validation without allocating 1 GiB RAM
      expect(elapsedMs).toBeLessThan(100);

      // Malicious iterations = 50
      const dosIter = Buffer.from(container);
      dosIter.writeUInt16BE(50, 14);
      await expectKilitDocErrorAsync(
        openKdoc(dosIter, keyBuf),
        'CORRUPTED_CONTAINER',
      );

      // Malicious parallelism = 32
      const dosPar = Buffer.from(container);
      dosPar.writeUInt16BE(32, 16);
      await expectKilitDocErrorAsync(
        openKdoc(dosPar, keyBuf),
        'CORRUPTED_CONTAINER',
      );
    } finally {
      zeroize(keyBuf);
    }
  });

  it('iç SHA-256 uyuşmazlığında INTEGRITY_MISMATCH fırlatır', async () => {
    const keyBuf = stringToSensitiveBuffer(generateAccessKey().key);
    const salt = generateSalt();
    const nonce = generateNonce();
    const doc = Buffer.from('gerçek veri', 'utf8');

    const badMeta = Buffer.from(
      JSON.stringify({
        originalName: 'bozuk.txt',
        extension: '.txt',
        ext: '.txt',
        mimeType: 'text/plain',
        size: doc.byteLength,
        sha256: '0'.repeat(64), // deliberately mismatched SHA-256
        createdAt: new Date().toISOString(),
      }),
      'utf8',
    );
    const inner = Buffer.alloc(4 + badMeta.byteLength + doc.byteLength);
    inner.writeUInt32BE(badMeta.byteLength, 0);
    inner.set(badMeta, 4);
    inner.set(doc, 4 + badMeta.byteLength);

    const headerBuf = encodeKdocHeader({
      version: KDOC_VERSION_1,
      flags: 0,
      kdfId: KDOC_KDF_ARGON2ID,
      cipherId: KDOC_CIPHER_AES_256_GCM,
      kdfMemoryKiB: 1024,
      kdfIterations: 1,
      kdfParallelism: 1,
      salt,
      nonce,
      ciphertextLength: BigInt(inner.byteLength),
    });

    const dk = await deriveKeyArgon2id(keyBuf, salt, FAST_TEST_KDF);
    try {
      const { ciphertext, authTag } = encryptAes256Gcm(
        dk,
        inner,
        headerBuf,
        nonce,
      );
      const crafted = Buffer.concat([headerBuf, ciphertext, authTag]);
      await expectKilitDocErrorAsync(
        openKdoc(crafted, keyBuf),
        'INTEGRITY_MISMATCH',
      );
    } finally {
      zeroize(keyBuf, dk, inner, badMeta);
    }
  });

  it('boş (0 bayt) belgeyi güvenle mühürler ve açar', async () => {
    const keyBuf = stringToSensitiveBuffer(generateAccessKey().key);
    try {
      const sealed = await sealKdoc(
        Buffer.alloc(0),
        { originalName: 'bos.txt', extension: '.txt', mimeType: 'text/plain' },
        keyBuf,
        { kdf: FAST_TEST_KDF },
      );
      const opened = await openKdoc(sealed.container, keyBuf);
      expect(opened.plaintext.byteLength).toBe(0);
      expect(opened.metadata.size).toBe(0);
      expect(opened.metadata.sha256).toBe(computeSha256Hex(Buffer.alloc(0)));
    } finally {
      zeroize(keyBuf);
    }
  });

  it('10 MB ikili belgeyi varsayılan RFC 9106 parametreleriyle eksiksiz ve hızlı biçimde mühürler/açar', async () => {
    const keyBuf = stringToSensitiveBuffer(generateAccessKey().key);
    const tenMiB = Buffer.alloc(10 * 1024 * 1024);
    for (let i = 0; i < tenMiB.byteLength; i += 4096) {
      tenMiB[i] = (i >>> 12) & 0xff;
    }

    try {
      const sealStart = performance.now();
      const sealed = await sealKdoc(
        tenMiB,
        {
          originalName: 'buyuk_rapor.pdf',
          extension: '.pdf',
          mimeType: 'application/pdf',
        },
        keyBuf,
      );
      const sealMs = performance.now() - sealStart;

      const openStart = performance.now();
      const opened = await openKdoc(new Uint8Array(sealed.container), keyBuf);
      const openMs = performance.now() - openStart;

      expect(opened.plaintext.byteLength).toBe(tenMiB.byteLength);
      expect(opened.plaintext.equals(tenMiB)).toBe(true);
      expect(opened.metadata.sha256).toBe(computeSha256Hex(tenMiB));
      expect(sealMs).toBeLessThan(3000);
      expect(openMs).toBeLessThan(3000);

      zeroize(opened.plaintext);
    } finally {
      zeroize(keyBuf);
    }
  });

  it('src/core modülleri Electron, React, DOM veya yasaklı Math.random() bağımlılığı içermez', () => {
    const coreDir = path.resolve(process.cwd(), 'src/core');
    const files = fs
      .readdirSync(coreDir)
      .filter((name) => name.endsWith('.ts'));
    expect(files.sort()).toEqual(
      expect.arrayContaining([
        'cipher.ts',
        'container.ts',
        'errors.ts',
        'fileHandler.ts',
        'index.ts',
        'kdf.ts',
        'keygen.ts',
        'memory.ts',
        'viewOnce.ts',
      ]),
    );

    for (const fileName of files) {
      const content = fs.readFileSync(path.join(coreDir, fileName), 'utf8');
      expect(content).not.toMatch(/from\s+['"]electron['"]/);
      expect(content).not.toMatch(/from\s+['"]react['"]/);
      expect(content).not.toMatch(/Math\.random/);
      expect(content).not.toMatch(/\bfetch\s*\(/);
      expect(content).not.toMatch(/console\./);
    }
  });
});
