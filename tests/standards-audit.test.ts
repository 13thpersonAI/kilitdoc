import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { argon2idAsync } from '@noble/hashes/argon2.js';
import type { IpcMainInvokeEvent } from 'electron';
import { afterEach, describe, expect, it } from 'vitest';
import {
  AES_GCM_AUTH_TAG_LENGTH,
  KDOC_HEADER_SIZE,
  ViewOnceKeyManager,
  decryptAes256Gcm,
  deriveKeyArgon2id,
  deriveSubkeysHkdfSha512,
  encryptAes256Gcm,
  generateAccessKey,
  generateKeyfileBytes,
  openKdoc,
  readValidatedDocumentFile,
  sealKdoc,
  stringToSensitiveBuffer,
  validateDocumentContent,
  zeroize,
} from '../src/core/index.js';
import {
  rfc8439DecryptChaCha20Poly1305,
  rfc8439EncryptChaCha20Poly1305,
} from '../src/core/chacha20poly1305.js';
import { ClipboardGuard } from '../src/main/clipboardGuard.js';
import {
  assertTrustedIpcEvent,
  registerIpcHandlers,
} from '../src/main/ipc.js';
import { RateLimiter } from '../src/main/rateLimiter.js';
import { isAllowedRequestUrl } from '../src/main/security.js';
import { IPC_CHANNELS } from '../src/shared/ipc-types.js';
import {
  MAX_OFFLINE_CONTAINER_BYTES,
  decodeBase64Chunked,
} from '../src/ui/offline-decryptor/decryptor.js';

const FAST_KDF = {
  memoryKiB: 4096,
  iterations: 2,
  parallelism: 1,
} as const;

const tempDirs: string[] = [];

async function makeTempDir(): Promise<string> {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'kilitdoc-standards-'));
  tempDirs.push(dir);
  return dir;
}

afterEach(async () => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir) {
      await fs.rm(dir, { recursive: true, force: true }).catch(() => undefined);
    }
  }
});

function computeShannonEntropyBitsPerByte(data: Uint8Array): number {
  if (data.byteLength === 0) {
    return 0;
  }
  const counts = new Uint32Array(256);
  for (let i = 0; i < data.byteLength; i += 1) {
    const value = data[i] ?? 0;
    counts[value] = (counts[value] ?? 0) + 1;
  }
  let entropy = 0;
  const total = data.byteLength;
  for (let i = 0; i < 256; i += 1) {
    const c = counts[i] ?? 0;
    if (c === 0) {
      continue;
    }
    const p = c / total;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

function computeHammingBitRatio(a: Uint8Array, b: Uint8Array): number {
  const len = Math.min(a.byteLength, b.byteLength);
  if (len === 0) {
    return 0;
  }
  let diffBits = 0;
  for (let i = 0; i < len; i += 1) {
    let x = (a[i] ?? 0) ^ (b[i] ?? 0);
    while (x !== 0) {
      diffBits += x & 1;
      x >>>= 1;
    }
  }
  return diffBits / (len * 8);
}

function manualHkdfSha512(
  ikm: Buffer,
  salt: Buffer,
  info: Buffer,
  length: number,
): Buffer {
  // RFC 5869 §2.2 Extract: PRK = HMAC-Hash(salt, IKM)
  const prk = crypto.createHmac('sha512', salt).update(ikm).digest();
  // RFC 5869 §2.3 Expand: T(i) = HMAC-Hash(PRK, T(i-1) | info | i)
  const blocks: Buffer[] = [];
  let prev = Buffer.alloc(0);
  let total = 0;
  let counter = 1;
  while (total < length) {
    prev = crypto
      .createHmac('sha512', prk)
      .update(prev)
      .update(info)
      .update(Buffer.from([counter]))
      .digest();
    blocks.push(prev);
    total += prev.byteLength;
    counter += 1;
  }
  return Buffer.concat(blocks).subarray(0, length);
}

describe('KilitDoc Tur 2 — Dünya Standartları, KAT Vektörleri & Kırmızı Takım Denetimi', () => {
  describe('1. Adli İkili Analiz (Key-Non-Existence & Sıfır Bilgi Sızıntısı)', () => {
    it('.kdoc v1 ve v2 kapsayıcıları ham anahtar, SHA-256(key), türetilmiş anahtar, dosya adı veya düz metin içermez', async () => {
      const secretKey = generateAccessKey({ length: 24, profile: 'readable-safe' }).key;
      const keyBuf = stringToSensitiveBuffer(secretKey);
      const keySha256Raw = crypto.createHash('sha256').update(keyBuf).digest();
      const keySha256Hex = keySha256Raw.toString('hex');
      const keyUtf16 = Buffer.from(secretKey, 'utf16le');
      const originalName = 'cok-gizli-rapor-2026.pdf';
      const secretMarker = 'GIZLI_BELGE_ICERIGI_987654';
      const plaintext = Buffer.from(`%PDF-1.7\n% ${secretMarker}\n%%EOF\n`, 'utf8');
      const keyfileBytes = generateKeyfileBytes(64);

      try {
        const v1 = await sealKdoc(
          plaintext,
          { originalName, extension: '.pdf', mimeType: 'application/pdf' },
          keyBuf,
          { kdfParams: FAST_KDF },
        );
        const v2 = await sealKdoc(
          plaintext,
          { originalName, extension: '.pdf', mimeType: 'application/pdf' },
          keyBuf,
          {
            cipherMode: 'cascade-aes-chacha',
            enablePadding: true,
            keyfileBytes,
            kdfParams: FAST_KDF,
          },
        );

        const derivedV1 = await deriveKeyArgon2id(keyBuf, v1.header.salt, {
          ...FAST_KDF,
          dkLen: 32,
        });

        const forbiddenNeedles: ReadonlyArray<{ label: string; buf: Buffer }> = [
          { label: 'raw-key-utf8', buf: Buffer.from(secretKey, 'utf8') },
          { label: 'raw-key-utf16le', buf: keyUtf16 },
          { label: 'sha256-key-raw', buf: keySha256Raw },
          { label: 'sha256-key-hex', buf: Buffer.from(keySha256Hex, 'ascii') },
          { label: 'derived-key-v1', buf: derivedV1 },
          { label: 'original-filename', buf: Buffer.from(originalName, 'utf8') },
          { label: 'plaintext-marker', buf: Buffer.from(secretMarker, 'utf8') },
        ];

        for (const [label, container] of [
          ['v1', v1.container],
          ['v2', v2.container],
        ] as const) {
          for (const needle of forbiddenNeedles) {
            expect(
              container.includes(needle.buf),
              `${label} kapsayıcısı ${needle.label} sızdırmamalı`,
            ).toBe(false);
          }
        }
        zeroize(derivedV1);
      } finally {
        zeroize(keyBuf, keyfileBytes);
      }
    });
  });

  describe('2. İstatistiksel Kriptografi & IND-CPA (NIST SP 800-22 Yaklaşımı)', () => {
    it('64 KiB tekdüze düz metin yüksek Shannon entropisi (>7.95 bit/bayt) ve IND-CPA rastgeleliği gösterir', async () => {
      const uniformPlaintext = Buffer.alloc(64 * 1024, 0x41); // tamamı 'A'
      const keyBuf = stringToSensitiveBuffer(generateAccessKey({ length: 20 }).key);

      try {
        const meta = {
          originalName: 'uniform.txt',
          extension: '.txt',
          mimeType: 'text/plain',
        };
        const sealedA = await sealKdoc(uniformPlaintext, meta, keyBuf, {
          cipherMode: 'cascade-aes-chacha',
          kdfParams: FAST_KDF,
        });
        const sealedB = await sealKdoc(uniformPlaintext, meta, keyBuf, {
          cipherMode: 'cascade-aes-chacha',
          kdfParams: FAST_KDF,
        });

        const ctA = sealedA.container.subarray(
          KDOC_HEADER_SIZE,
          sealedA.container.byteLength - AES_GCM_AUTH_TAG_LENGTH,
        );
        const ctB = sealedB.container.subarray(
          KDOC_HEADER_SIZE,
          sealedB.container.byteLength - AES_GCM_AUTH_TAG_LENGTH,
        );

        const entropyA = computeShannonEntropyBitsPerByte(ctA);
        const entropyB = computeShannonEntropyBitsPerByte(ctB);
        expect(entropyA).toBeGreaterThan(7.95);
        expect(entropyB).toBeGreaterThan(7.95);

        // IND-CPA: aynı girdi ve aynı anahtarla tuz, nonce, şifreli metin ve etiket tamamen farklı olmalı
        expect(sealedA.header.salt.equals(sealedB.header.salt)).toBe(false);
        expect(sealedA.header.nonce.equals(sealedB.header.nonce)).toBe(false);
        expect(ctA.equals(ctB)).toBe(false);

        const hammingRatio = computeHammingBitRatio(ctA, ctB);
        expect(hammingRatio).toBeGreaterThan(0.45);
        expect(hammingRatio).toBeLessThan(0.55);
      } finally {
        zeroize(keyBuf);
      }
    });
  });

  describe('3. Resmi Dünya Standartları KAT Vektörleri (NIST & IETF)', () => {
    it('NIST SP 800-38D (AES-256-GCM Test Case 16) resmi vektörünü bit-bazında doğrular', () => {
      const key = Buffer.from(
        'feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308',
        'hex',
      );
      const iv = Buffer.from('cafebabefacedbaddecaf888', 'hex');
      const plaintext = Buffer.from(
        'd9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72' +
          '1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39',
        'hex',
      );
      const aad = Buffer.from('feedfacedeadbeeffeedfacedeadbeefabaddad2', 'hex');
      const expectedCt = Buffer.from(
        '522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa' +
          '8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662',
        'hex',
      );
      const expectedTag = Buffer.from('76fc6ece0f4e1768cddf8853bb2d551b', 'hex');

      const encrypted = encryptAes256Gcm(key, plaintext, aad, iv);
      expect(encrypted.ciphertext.equals(expectedCt)).toBe(true);
      expect(encrypted.authTag.equals(expectedTag)).toBe(true);

      const decrypted = decryptAes256Gcm(
        key,
        iv,
        expectedCt,
        expectedTag,
        aad,
      );
      expect(decrypted.equals(plaintext)).toBe(true);
    });

    it('IETF RFC 8439 §2.8.2 (ChaCha20-Poly1305) resmi vektörünü bit-bazında doğrular', () => {
      const key = Buffer.from(
        '808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f',
        'hex',
      );
      const nonce = Buffer.from('070000004041424344454647', 'hex');
      const aad = Buffer.from('50515253c0c1c2c3c4c5c6c7', 'hex');
      const plaintext = Buffer.from(
        "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.",
        'ascii',
      );
      const expectedCt = Buffer.from(
        'd31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6' +
          '3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36' +
          '92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc' +
          '3ff4def08e4b7a9de576d26586cec64b6116',
        'hex',
      );
      const expectedTag = Buffer.from('1ae10b594f09e26a7e902ecbd0600691', 'hex');

      const encrypted = rfc8439EncryptChaCha20Poly1305(
        key,
        nonce,
        plaintext,
        aad,
      );
      expect(encrypted.ciphertext.equals(expectedCt)).toBe(true);
      expect(encrypted.authTag.equals(expectedTag)).toBe(true);

      const decrypted = rfc8439DecryptChaCha20Poly1305(
        key,
        nonce,
        expectedCt,
        expectedTag,
        aad,
      );
      expect(decrypted.equals(plaintext)).toBe(true);
    });

    it('IETF RFC 5869 (HKDF-SHA-512) ve IETF RFC 9106 (Argon2id OpenSSL ↔ @noble/hashes) paritesini doğrular', async () => {
      const ikm = Buffer.alloc(32, 0x0b);
      const salt = Buffer.from('000102030405060708090a0b0c', 'hex');
      const infoStr = 'kilitdoc-rfc5869-kat-domain';
      const infoBuf = Buffer.from(infoStr, 'utf8');

      const derivedSubkey = deriveSubkeysHkdfSha512(ikm, salt, infoStr, 82);
      const expectedSubkey = manualHkdfSha512(ikm, salt, infoBuf, 82);
      expect(derivedSubkey.equals(expectedSubkey)).toBe(true);

      const password = stringToSensitiveBuffer('KilitDoc-RFC9106-Parity!');
      const argonSalt = Buffer.from('112233445566778899aabbccddeeff00', 'hex');
      const opensslOut = await deriveKeyArgon2id(password, argonSalt, {
        memoryKiB: 4096,
        iterations: 3,
        parallelism: 1,
        dkLen: 32,
      });
      const nobleOut = await argon2idAsync(password, argonSalt, {
        m: 4096,
        t: 3,
        p: 1,
        dkLen: 32,
      });
      expect(opensslOut.equals(Buffer.from(nobleOut))).toBe(true);
      zeroize(password, opensslOut);
    });
  });

  describe('4. [SEC-10] Paralel Decrypt Yarış Koruması & Kuyruk Sınırı (Anti-OOM DoS)', () => {
    it('5 paralel yanlış-anahtarlı DECRYPT_FILE çağrısını seri çalıştırır ve gecikmeleri atlamaz', async () => {
      const dir = await makeTempDir();
      const kdocPath = path.join(dir, 'hedef.kdoc');
      const keyBuf = stringToSensitiveBuffer(generateAccessKey({ length: 20 }).key);
      const sealed = await sealKdoc(
        Buffer.from('seri kilit testi'),
        { originalName: 'seri.txt', extension: '.txt', mimeType: 'text/plain' },
        keyBuf,
        { kdfParams: FAST_KDF },
      );
      await fs.writeFile(kdocPath, sealed.container);
      zeroize(keyBuf);

      const failureSleeps: number[] = [];
      const rateLimiter = new RateLimiter({
        delaysMs: [0, 500, 1500, 3000, 5000],
        maxConcurrent: 2,
        maxQueueSize: 8,
        sleep: async (ms) => {
          failureSleeps.push(ms);
        },
      });

      const handlers = new Map<string, (...args: unknown[]) => unknown>();
      const uiEntryUrl =
        process.platform === 'win32'
          ? 'file:///C:/app/dist/ui/index.html'
          : 'file:///app/dist/ui/index.html';

      registerIpcHandlers({
        ipcMain: {
          handle: (ch, fn) => {
            handlers.set(ch, fn as (...args: unknown[]) => unknown);
          },
          removeHandler: (ch) => {
            handlers.delete(ch);
          },
        },
        dialog: {
          showOpenDialog: async () => ({ canceled: true, filePaths: [] }),
          showSaveDialog: async () => ({ canceled: true, filePath: '' }),
        },
        app: { getVersion: () => '2.0.0' },
        devOrigin: null,
        allowedUiEntryUrl: uiEntryUrl,
        rateLimiter,
        viewOnceManager: new ViewOnceKeyManager({ sessionTtlMs: 0 }),
        clipboardGuard: new ClipboardGuard({
          readText: () => '',
          writeText: () => undefined,
        }),
      });

      const decryptFn = handlers.get(IPC_CHANNELS.DECRYPT_FILE)!;
      const trustedEvent = {
        senderFrame: { url: uiEntryUrl },
        sender: { isDestroyed: () => false, send: () => undefined },
      } as unknown as IpcMainInvokeEvent;

      // 5 paralel yanlış-anahtarlı deneme gönder
      const results = await Promise.allSettled(
        Array.from({ length: 5 }, (_, idx) =>
          decryptFn(trustedEvent, {
            inputPath: kdocPath,
            accessKey: `YanlisAnahtar_00000${idx}`,
          }),
        ),
      );

      expect(results.every((r) => r.status === 'rejected')).toBe(true);
      expect(rateLimiter.getFailureCount(kdocPath)).toBe(5);
      expect(failureSleeps).toContain(500);
      expect(failureSleeps).toContain(1500);
      expect(failureSleeps).toContain(3000);
      expect(failureSleeps).toContain(5000);
      expect(failureSleeps.filter((ms) => ms === 5000).length).toBeGreaterThanOrEqual(2);
    });

    it('maxQueueSize sınırını aşan eşzamanlı KDF isteklerini hemen reddeder', async () => {
      const limiter = new RateLimiter({
        maxConcurrent: 1,
        maxQueueSize: 1,
      });

      let releaseFirst!: () => void;
      let markFirstStarted!: () => void;
      const firstStarted = new Promise<void>((resolve) => {
        markFirstStarted = resolve;
      });
      const p1 = limiter.runWithGlobalLimit(
        () =>
          new Promise<string>((resolve) => {
            markFirstStarted();
            releaseFirst = () => resolve('done-1');
          }),
      );
      await firstStarted;
      const p2 = limiter.runWithGlobalLimit(async () => 'done-2');
      // 3. istek kuyruk sınırını (maxQueueSize=1) aşmalı
      await expect(
        limiter.runWithGlobalLimit(async () => 'overflow'),
      ).rejects.toMatchObject({ code: 'FILE_IO_ERROR' });

      releaseFirst();
      expect(await p1).toBe('done-1');
      expect(await p2).toBe('done-2');
    });
  });

  describe('5. [SEC-11 & SEC-14] Kendini Ezme, Sınırlı Okuma, PDF Polyglot & Sıkı UTF-8', () => {
    it('ENCRYPT_FILE ve DECRYPT_FILE kaynak belge veya keyfile üzerine yazmayı INVALID_FILE_PATH ile reddeder', async () => {
      const dir = await makeTempDir();
      const docPath = path.join(dir, 'kaynak.kdoc');
      const keyfilePath = path.join(dir, 'anahtar.kkey');
      const txtPath = path.join(dir, 'orijinal.txt');
      const rawKey = generateAccessKey({ length: 20 }).key;
      const keyBuf = stringToSensitiveBuffer(rawKey);
      await fs.writeFile(keyfilePath, generateKeyfileBytes(64));
      await fs.writeFile(txtPath, 'ozel icerik', 'utf8');

      const sealed = await sealKdoc(
        Buffer.from('orijinal icerik'),
        { originalName: 'orijinal.txt', extension: '.txt', mimeType: 'text/plain' },
        keyBuf,
        { kdfParams: FAST_KDF },
      );
      await fs.writeFile(docPath, sealed.container);
      zeroize(keyBuf);

      let nextSaveTarget = docPath;
      const handlers = new Map<string, (...args: unknown[]) => unknown>();
      const uiEntryUrl =
        process.platform === 'win32'
          ? 'file:///C:/app/dist/ui/index.html'
          : 'file:///app/dist/ui/index.html';

      registerIpcHandlers({
        ipcMain: {
          handle: (ch, fn) => {
            handlers.set(ch, fn as (...args: unknown[]) => unknown);
          },
          removeHandler: (ch) => {
            handlers.delete(ch);
          },
        },
        dialog: {
          showOpenDialog: async () => ({ canceled: true, filePaths: [] }),
          showSaveDialog: async () => ({
            canceled: false,
            filePath: nextSaveTarget,
          }),
        },
        app: { getVersion: () => '2.0.0' },
        devOrigin: null,
        allowedUiEntryUrl: uiEntryUrl,
        viewOnceManager: new ViewOnceKeyManager({ sessionTtlMs: 0 }),
        clipboardGuard: new ClipboardGuard({
          readText: () => '',
          writeText: () => undefined,
        }),
      });

      const trustedEvent = {
        senderFrame: { url: uiEntryUrl },
        sender: { isDestroyed: () => false, send: () => undefined },
      } as unknown as IpcMainInvokeEvent;

      // DECRYPT_FILE: .kdoc üzerine yazma engeli
      nextSaveTarget = docPath;
      await expect(
        handlers.get(IPC_CHANNELS.DECRYPT_FILE)!(trustedEvent, {
          inputPath: docPath,
          accessKey: rawKey,
        }),
      ).rejects.toThrow(/INVALID_FILE_PATH/);

      // ENCRYPT_FILE: .kkey üzerine yazma engeli (uzantı ekleneceğinden doc.txt için kaynak path simülasyonu)
      const txtDocPath = path.join(dir, 'belge.kdoc');
      await fs.writeFile(txtDocPath, 'metin', 'utf8');
      nextSaveTarget = txtPath;
      // .kdoc uzantılı kaynak dosya kontrolü için keyfilePath === outputPath testi
      const kdocKeyfile = path.join(dir, 'korunan.kdoc');
      await fs.writeFile(kdocKeyfile, generateKeyfileBytes(64));
      nextSaveTarget = kdocKeyfile;
      await expect(
        handlers.get(IPC_CHANNELS.ENCRYPT_FILE)!(trustedEvent, {
          inputPath: txtPath,
          keyLength: 20,
          alphabetProfile: 'readable-safe',
          anonymousOutputName: false,
          keyfilePath: kdocKeyfile,
        }),
      ).rejects.toThrow(/INVALID_FILE_PATH/);
    });

    it('sınırlı okuma maxBytes üstü dosyaları FILE_TOO_LARGE ile reddeder ve PDF polyglot ön eklerini engeller', async () => {
      const dir = await makeTempDir();
      const bigFile = path.join(dir, 'buyuk.txt');
      await fs.writeFile(bigFile, Buffer.alloc(2048, 0x61));

      await expect(readValidatedDocumentFile(bigFile, 1024)).rejects.toMatchObject({
        code: 'FILE_TOO_LARGE',
      });

      // Tehlikeli PDF polyglot ön ekleri reddedilmeli
      const polyglots: ReadonlyArray<Buffer> = [
        Buffer.concat([Buffer.from([0x4d, 0x5a, 0x90, 0x00]), Buffer.from('%PDF-1.7\n')]),
        Buffer.from('<script>alert(1)</script>\n%PDF-1.7\n', 'ascii'),
        Buffer.concat([Buffer.from([0x7f, 0x45, 0x4c, 0x46]), Buffer.from('%PDF-1.7\n')]),
      ];
      for (const sample of polyglots) {
        expect(() => validateDocumentContent('.pdf', sample)).toThrow();
      }

      // Geçerli PDF kabul edilmeli
      expect(() =>
        validateDocumentContent('.pdf', Buffer.from('%PDF-1.7\n%ok\n%%EOF\n', 'ascii')),
      ).not.toThrow();
    });

    it('container.ts geçersiz UTF-8 baytları içeren üst veriyi reddeder', async () => {
      const keyBuf = stringToSensitiveBuffer(generateAccessKey({ length: 20 }).key);
      const validMeta = Buffer.from(
        JSON.stringify({
          originalName: 'test.txt',
          extension: '.txt',
          mimeType: 'text/plain',
          size: 0,
          sha256: crypto.createHash('sha256').update(Buffer.alloc(0)).digest('hex'),
        }),
        'utf8',
      );
      // Geçerli ASCII içindeki 't' harfini geçersiz UTF-8 continuation/overlong baytı ile bozarak doğrudan
      // AES-256-GCM zarfı inşa et
      const badMeta = Buffer.from(validMeta);
      const badIdx = badMeta.indexOf(Buffer.from('test.txt', 'ascii'));
      badMeta[badIdx] = 0xff;
      badMeta[badIdx + 1] = 0xfe;

      const inner = Buffer.alloc(4 + badMeta.byteLength);
      inner.writeUInt32BE(badMeta.byteLength, 0);
      inner.set(badMeta, 4);

      const salt = crypto.randomBytes(16);
      const nonce = crypto.randomBytes(12);
      const header = Buffer.alloc(KDOC_HEADER_SIZE);
      header.write('KDOC', 0, 'ascii');
      header.writeUInt16BE(1, 4);
      header.writeUInt16BE(0, 6);
      header.writeUInt8(1, 8);
      header.writeUInt8(1, 9);
      header.writeUInt32BE(FAST_KDF.memoryKiB, 10);
      header.writeUInt16BE(FAST_KDF.iterations, 14);
      header.writeUInt16BE(FAST_KDF.parallelism, 16);
      header.set(salt, 18);
      header.set(nonce, 34);
      header.writeBigUInt64BE(BigInt(inner.byteLength), 46);

      const dk = await deriveKeyArgon2id(keyBuf, salt, { ...FAST_KDF, dkLen: 32 });
      const enc = encryptAes256Gcm(dk, inner, header, nonce);
      const forged = Buffer.concat([header, enc.ciphertext, enc.authTag]);

      await expect(openKdoc(forged, keyBuf)).rejects.toMatchObject({
        code: 'CORRUPTED_CONTAINER',
      });
      zeroize(keyBuf, dk);
    });
  });

  describe('6. [SEC-12 & SEC-13] Subframe IPC, data: URL Kısıtlaması & Çevrimdışı Base64 DoS', () => {
    it('assertTrustedIpcEvent alt çerçeveden (subframe) gelen çağrıları reddeder, mainFrame çağrısını kabul eder', () => {
      const uiEntryUrl =
        process.platform === 'win32'
          ? 'file:///C:/app/dist/ui/index.html'
          : 'file:///app/dist/ui/index.html';
      const mainFrame = { url: uiEntryUrl };
      const subFrame = { url: uiEntryUrl };

      expect(() =>
        assertTrustedIpcEvent(
          {
            senderFrame: subFrame as never,
            sender: { mainFrame } as never,
          },
          null,
          uiEntryUrl,
        ),
      ).toThrow(
        expect.objectContaining({
          code: 'UNAUTHORIZED_IPC',
        }),
      );

      expect(() =>
        assertTrustedIpcEvent(
          {
            senderFrame: mainFrame as never,
            sender: { mainFrame } as never,
          },
          null,
          uiEntryUrl,
        ),
      ).not.toThrow();
    });

    it('isAllowedRequestUrl yalnızca güvenli data:image/* URI türlerine izin verir', () => {
      expect(isAllowedRequestUrl('data:image/png;base64,AAAA', null)).toBe(true);
      expect(isAllowedRequestUrl('data:image/svg+xml,<svg/>', null)).toBe(true);
      expect(
        isAllowedRequestUrl('data:text/html,<script>alert(1)</script>', null),
      ).toBe(false);
      expect(
        isAllowedRequestUrl('data:application/javascript,alert(1)', null),
      ).toBe(false);
    });

    it('decodeBase64Chunked MAX_OFFLINE_CONTAINER_BYTES üstü sahte yükü tahsis yapmadan reddeder', () => {
      const overLimitChars = Math.ceil((MAX_OFFLINE_CONTAINER_BYTES + 16) / 3) * 4;
      const hugeFakeBase64 = 'A'.repeat(overLimitChars);
      expect(() => decodeBase64Chunked(hugeFakeBase64)).toThrow(
        /izin verilen maksimum boyutu aşıyor/,
      );
    });
  });
});
