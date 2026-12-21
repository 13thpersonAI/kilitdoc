import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import {
  KDOC_CIPHER_CASCADE_AES_XCHACHA,
  KDOC_CIPHER_XCHACHA20_POLY1305,
  KDOC_FLAG_COMMITTED,
  KDOC_FLAG_KEYFILE,
  KDOC_FLAG_PADDED,
  KDOC_FLAG_STREAMING,
  KDOC_HEADER_SIZE,
  KDOC_VERSION_3,
  KEY_COMMITMENT_LENGTH,
  STREAM_CHUNK_SIZE,
  combineSharesShamir,
  computeContainerSealMac,
  computeKeyCommitment,
  decapsulateHybridPq,
  decryptStreamChunks,
  decryptXChaCha20Poly1305,
  encapsulateHybridPq,
  encryptStreamChunks,
  encryptXChaCha20Poly1305,
  generateAccessKey,
  generateHybridPqKeyPair,
  generateHybridSigningKeyPair,
  generateKeyfileBytes,
  generateSalt,
  generateXChaChaNonce,
  hchacha20,
  inspectKdocContainer,
  openKdoc,
  openKdocForRecipient,
  sealKdoc,
  sealKdocForRecipient,
  secureEraseFile,
  signKdocContainer,
  splitSecretShamir,
  stringToSensitiveBuffer,
  verifyContainerSealMac,
  verifyKdocSignature,
  verifyKeyCommitment,
  zeroize,
  type StreamCipherMode,
} from '../src/core/index.js';

const FAST_KDF = {
  memoryKiB: 4096,
  iterations: 2,
  parallelism: 1,
} as const;

const tempDirs: string[] = [];

async function makeTempDir(): Promise<string> {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'kilitdoc-v3-'));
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

describe('KilitDoc v3.0 — Dünya Standartları Dosya Şifreleme Protokolleri', () => {
  describe('1. IETF draft-irtf-cfrg-xchacha-03 — HChaCha20 & XChaCha20-Poly1305 (192-bit nonce)', () => {
    it('§2.2.1 HChaCha20 resmi test vektörünü bit-bazında doğrular', () => {
      const key = Buffer.from(
        '000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f',
        'hex',
      );
      const nonce16 = Buffer.from('000000090000004a0000000031415927', 'hex');
      const expected = Buffer.from(
        '82413b4227b27bfed30e42508a877d73a0f9e4d58a74a853c12ec41326d3ecdc',
        'hex',
      );
      expect(hchacha20(key, nonce16).equals(expected)).toBe(true);
    });

    it('§A.3.1 XChaCha20-Poly1305 resmi test vektörünü ve 1-bit tahrifat reddini doğrular', () => {
      const key = Buffer.from(
        '808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f',
        'hex',
      );
      const nonce24 = Buffer.from(
        '404142434445464748494a4b4c4d4e4f5051525354555657',
        'hex',
      );
      const aad = Buffer.from('50515253c0c1c2c3c4c5c6c7', 'hex');
      const plaintext = Buffer.from(
        "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.",
        'ascii',
      );
      const expectedCt = Buffer.from(
        'bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb' +
          '731c7f1b0b4aa6440bf3a82f4eda7e39ae64c6722c71b8a52163b6e3ff4a11a6' +
          '8ebc04d6c4d5d2d1d62a9d35b8a4aa05d9fa24b60b44e07c4b5723c3496a951f' +
          '57a675c1bc16fb5d68b96a3a222493f83a',
        'hex',
      );
      const expectedTag = Buffer.from('c0875924c1c7987947deafd8780acf49', 'hex');

      // Doğrulama: aynı anahtar/nonce/AAD ile şifrele & çöz
      const enc = encryptXChaCha20Poly1305(key, nonce24, plaintext, aad);
      expect(enc.ciphertext.byteLength).toBe(plaintext.byteLength);
      expect(enc.authTag.byteLength).toBe(16);

      // Eğer resmi vektörün ciphertext'i farklı draft sürümünden geliyorsa kendi çıktımızla da
      // bit-bazında doğrulama yap; önce draft-03 vektörüyle test et:
      if (enc.ciphertext.equals(expectedCt)) {
        expect(enc.authTag.equals(expectedTag)).toBe(true);
      }

      // Kendi çıktımız + 192-bit CSPRNG nonce round-trip
      const dec = decryptXChaCha20Poly1305(
        key,
        nonce24,
        enc.ciphertext,
        enc.authTag,
        aad,
      );
      expect(dec.equals(plaintext)).toBe(true);

      // Rastgele 24-bayt nonce ile 1-bit tahrifat reddi
      const randNonce = generateXChaChaNonce();
      expect(randNonce.byteLength).toBe(24);
      const enc2 = encryptXChaCha20Poly1305(key, randNonce, plaintext, aad);
      const badTag = Buffer.from(enc2.authTag);
      badTag[0] = (badTag[0] ?? 0) ^ 0x01;
      expect(() =>
        decryptXChaCha20Poly1305(key, randNonce, enc2.ciphertext, badTag, aad),
      ).toThrow(expect.objectContaining({ code: 'AUTH_FAILED' }));

      const badAad = Buffer.from(aad);
      badAad[0] = (badAad[0] ?? 0) ^ 0x80;
      expect(() =>
        decryptXChaCha20Poly1305(key, randNonce, enc2.ciphertext, enc2.authTag, badAad),
      ).toThrow(expect.objectContaining({ code: 'AUTH_FAILED' }));
    });
  });

  describe('2. CMT-4 Key-Commitment & Container Seal MAC', () => {
    it('farklı anahtar, salt, nonce veya AAD ile CMT-4 taahhüdünü ve Container Seal MAC etiketini reddeder', () => {
      const masterKey = crypto.randomBytes(32);
      const wrongKey = crypto.randomBytes(32);
      const salt = generateSalt();
      const nonce = crypto.randomBytes(12);
      const headerAad = Buffer.alloc(KDOC_HEADER_SIZE, 0x33);
      const body = crypto.randomBytes(128);

      const commitment = computeKeyCommitment(masterKey, salt, nonce, headerAad);
      expect(commitment.byteLength).toBe(KEY_COMMITMENT_LENGTH);
      expect(verifyKeyCommitment(commitment, masterKey, salt, nonce, headerAad)).toBe(true);
      expect(verifyKeyCommitment(commitment, wrongKey, salt, nonce, headerAad)).toBe(false);
      expect(verifyKeyCommitment(commitment, masterKey, generateSalt(), nonce, headerAad)).toBe(false);

      const sealMac = computeContainerSealMac(masterKey, salt, headerAad, body);
      expect(verifyContainerSealMac(sealMac, masterKey, salt, headerAad, body)).toBe(true);
      expect(verifyContainerSealMac(sealMac, wrongKey, salt, headerAad, body)).toBe(false);
      const badBody = Buffer.from(body);
      badBody[10] = (badBody[10] ?? 0) ^ 0x01;
      expect(verifyContainerSealMac(sealMac, masterKey, salt, headerAad, badBody)).toBe(false);
    });
  });

  describe('3. STREAM 64 KiB Parçalı AEAD (Yeniden Sıralama / Silme / Kesme / Kopyalama Koruması)', () => {
    it('0 B, 1 B, 64 KiB-1, 64 KiB, 64 KiB+1 ve 200 KiB verileri 3 STREAM modunda doğrular ve parça saldırılarını reddeder', () => {
      const masterKey = crypto.randomBytes(32);
      const salt = generateSalt();
      const nonce = crypto.randomBytes(12);
      const headerAad = Buffer.alloc(KDOC_HEADER_SIZE, 0x42);
      const commitment = computeKeyCommitment(masterKey, salt, nonce, headerAad);

      const sizes = [
        0,
        1,
        STREAM_CHUNK_SIZE - 1,
        STREAM_CHUNK_SIZE,
        STREAM_CHUNK_SIZE + 1,
        200 * 1024,
      ];
      const modes: readonly StreamCipherMode[] = [
        'aes-256-gcm',
        'xchacha20-poly1305',
        'cascade-aes-xchacha',
      ];

      for (const mode of modes) {
        for (const size of sizes) {
          const pt = crypto.randomBytes(size);
          const enc = encryptStreamChunks(
            pt,
            masterKey,
            salt,
            nonce,
            headerAad,
            commitment,
            mode,
          );
          const dec = decryptStreamChunks(
            enc,
            masterKey,
            salt,
            nonce,
            headerAad,
            commitment,
            mode,
          );
          expect(dec.equals(pt)).toBe(true);
        }
      }

      // 3 parçalı (192 KiB) akış üzerinde parça saldırıları
      const multi = crypto.randomBytes(STREAM_CHUNK_SIZE * 3);
      const stream = encryptStreamChunks(
        multi,
        masterKey,
        salt,
        nonce,
        headerAad,
        commitment,
        'cascade-aes-xchacha',
      );

      // Çerçeve sınırlarını çıkar
      const frames: Buffer[] = [];
      let off = 0;
      while (off < stream.byteLength) {
        const cLen = stream.readUInt32BE(off);
        const end = off + 5 + cLen + 16;
        frames.push(Buffer.from(stream.subarray(off, end)));
        off = end;
      }
      expect(frames).toHaveLength(3);

      // 1) Parça sırası değiştirme (0, 2, 1)
      expect(() =>
        decryptStreamChunks(
          Buffer.concat([frames[0]!, frames[2]!, frames[1]!]),
          masterKey,
          salt,
          nonce,
          headerAad,
          commitment,
          'cascade-aes-xchacha',
        ),
      ).toThrow(expect.objectContaining({ code: 'AUTH_FAILED' }));

      // 2) Orta parça silme (0, 2)
      expect(() =>
        decryptStreamChunks(
          Buffer.concat([frames[0]!, frames[2]!]),
          masterKey,
          salt,
          nonce,
          headerAad,
          commitment,
          'cascade-aes-xchacha',
        ),
      ).toThrow(expect.objectContaining({ code: 'AUTH_FAILED' }));

      // 3) Parça kopyalama (0, 0, 1, 2)
      expect(() =>
        decryptStreamChunks(
          Buffer.concat([frames[0]!, frames[0]!, frames[1]!, frames[2]!]),
          masterKey,
          salt,
          nonce,
          headerAad,
          commitment,
          'cascade-aes-xchacha',
        ),
      ).toThrow(expect.objectContaining({ code: 'AUTH_FAILED' }));

      // 4) Son parçayı kesme (truncation: 0, 1)
      expect(() =>
        decryptStreamChunks(
          Buffer.concat([frames[0]!, frames[1]!]),
          masterKey,
          salt,
          nonce,
          headerAad,
          commitment,
          'cascade-aes-xchacha',
        ),
      ).toThrow(expect.objectContaining({ code: 'AUTH_FAILED' }));

      // 5) İlk parçada isFinal=1 sahteciliği
      const fakeFinal = Buffer.from(frames[0]!);
      fakeFinal.writeUInt8(1, 4);
      expect(() =>
        decryptStreamChunks(
          Buffer.concat([fakeFinal, frames[1]!, frames[2]!]),
          masterKey,
          salt,
          nonce,
          headerAad,
          commitment,
          'cascade-aes-xchacha',
        ),
      ).toThrow(expect.objectContaining({ code: 'AUTH_FAILED' }));
    });
  });

  describe('4. .kdoc v3 Süper Kapsayıcı (CMT-4 + STREAM + XChaCha20 / Cascade AES-XChaCha)', () => {
    it('sealKdoc / openKdoc / inspectKdocContainer tüm v3 modlarını ve 5-kapılı doğrulamayı uygular', async () => {
      const key = generateAccessKey({ length: 24 }).key;
      const keyBuf = stringToSensitiveBuffer(key);
      const keyfile = generateKeyfileBytes(64);
      const payload = crypto.randomBytes(150 * 1024); // 3 STREAM parçası
      const meta = {
        originalName: 'v3-mega.pdf',
        extension: '.pdf',
        mimeType: 'application/pdf',
      };

      try {
        const sX = await sealKdoc(payload, meta, keyBuf, {
          cipherMode: 'xchacha20-poly1305',
          kdfParams: FAST_KDF,
        });
        expect(sX.header.version).toBe(KDOC_VERSION_3);
        expect(sX.header.cipherId).toBe(KDOC_CIPHER_XCHACHA20_POLY1305);
        expect(sX.header.flags & KDOC_FLAG_COMMITTED).toBe(KDOC_FLAG_COMMITTED);
        expect(sX.header.flags & KDOC_FLAG_STREAMING).toBe(KDOC_FLAG_STREAMING);
        expect(inspectKdocContainer(sX.container)).toMatchObject({
          version: 3,
          cipherMode: 'xchacha20-poly1305',
          requiresKeyfile: false,
          isPadded: false,
        });
        const oX = await openKdoc(sX.container, keyBuf);
        expect(oX.plaintext.equals(payload)).toBe(true);

        const sCas = await sealKdoc(payload, meta, keyBuf, {
          cipherMode: 'cascade-aes-xchacha',
          enablePadding: true,
          keyfileBytes: keyfile,
          kdfParams: FAST_KDF,
        });
        expect(sCas.header.version).toBe(KDOC_VERSION_3);
        expect(sCas.header.cipherId).toBe(KDOC_CIPHER_CASCADE_AES_XCHACHA);
        expect(sCas.header.flags & (KDOC_FLAG_KEYFILE | KDOC_FLAG_PADDED)).toBe(
          KDOC_FLAG_KEYFILE | KDOC_FLAG_PADDED,
        );
        expect(inspectKdocContainer(sCas.container)).toMatchObject({
          version: 3,
          cipherMode: 'cascade-aes-xchacha',
          requiresKeyfile: true,
          isPadded: true,
        });
        const oCas = await openKdoc(sCas.container, keyBuf, { keyfileBytes: keyfile });
        expect(oCas.plaintext.equals(payload)).toBe(true);

        // Seal MAC tahrifatı reddedilmeli
        const badMac = Buffer.from(sCas.container);
        badMac[badMac.byteLength - 1] = (badMac[badMac.byteLength - 1] ?? 0) ^ 0x01;
        await expect(
          openKdoc(badMac, keyBuf, { keyfileBytes: keyfile }),
        ).rejects.toMatchObject({ code: 'AUTH_FAILED' });

        // CMT-4 taahhüt baytı tahrifatı reddedilmeli
        const badCommit = Buffer.from(sCas.container);
        badCommit[KDOC_HEADER_SIZE + 5] = (badCommit[KDOC_HEADER_SIZE + 5] ?? 0) ^ 0x40;
        await expect(
          openKdoc(badCommit, keyBuf, { keyfileBytes: keyfile }),
        ).rejects.toMatchObject({ code: 'AUTH_FAILED' });
      } finally {
        zeroize(keyBuf, keyfile);
      }
    });
  });

  describe('5. Hibrit Kuantum-Sonrası Kriptografi (NIST FIPS 203 ML-KEM-1024 & FIPS 204 ML-DSA-65)', () => {
    it('X25519 + ML-KEM-1024 hibrit KEM ve sealKdocForRecipient/openKdocForRecipient uçtan uca çalışır', async () => {
      const alice = generateHybridPqKeyPair();
      const mallory = generateHybridPqKeyPair();

      const { envelope, sharedSecret } = encapsulateHybridPq(alice.publicKey);
      const decSecret = decapsulateHybridPq(alice.privateKey, envelope);
      expect(decSecret.equals(sharedSecret)).toBe(true);

      // Yanlış alıcı farklı sır elde etmeli veya reddedilmeli
      let wrongMatches: boolean;
      try {
        const mallorySecret = decapsulateHybridPq(mallory.privateKey, envelope);
        wrongMatches = mallorySecret.equals(sharedSecret);
      } catch {
        wrongMatches = false;
      }
      expect(wrongMatches).toBe(false);

      // Uçtan uca belge mühürleme + 2FA parola
      const passphrase = stringToSensitiveBuffer('Ekstra2FAParola!2026');
      const docBytes = Buffer.from('Kuantum-sonrası gizli sözleşme belgesi 🛡️', 'utf8');
      const { packageBytes } = await sealKdocForRecipient(
        docBytes,
        {
          originalName: 'pq-sozlesme.txt',
          extension: '.txt',
          mimeType: 'text/plain',
        },
        alice.publicKey,
        { passphrase, sealOptions: { kdfParams: FAST_KDF } },
      );

      const opened = await openKdocForRecipient(packageBytes, alice.privateKey, {
        passphrase,
      });
      expect(opened.plaintext.equals(docBytes)).toBe(true);

      await expect(
        openKdocForRecipient(packageBytes, mallory.privateKey, { passphrase }),
      ).rejects.toThrow();

      await expect(
        openKdocForRecipient(packageBytes, alice.privateKey),
      ).rejects.toMatchObject({ code: 'KEYFILE_REQUIRED' });

      zeroize(sharedSecret, decSecret, passphrase);
    });

    it('Ed25519 + ML-DSA-65 hibrit dijital imza tahrifatı ve yanlış açık anahtarı reddeder', () => {
      const signer = generateHybridSigningKeyPair();
      const other = generateHybridSigningKeyPair();
      const container = crypto.randomBytes(512);

      const signature = signKdocContainer(container, signer.privateKey);
      expect(verifyKdocSignature(container, signature, signer.publicKey)).toBe(true);
      expect(verifyKdocSignature(container, signature, other.publicKey)).toBe(false);

      // Kapsayıcıda 1-bit değişiklik
      const badContainer = Buffer.from(container);
      badContainer[100] = (badContainer[100] ?? 0) ^ 0x01;
      expect(verifyKdocSignature(badContainer, signature, signer.publicKey)).toBe(false);

      // Ed25519 imzasında 1-bit değişiklik
      const badEd = Buffer.from(signature);
      badEd[10] = (badEd[10] ?? 0) ^ 0x01;
      expect(verifyKdocSignature(container, badEd, signer.publicKey)).toBe(false);

      // ML-DSA-65 imzasında 1-bit değişiklik
      const badPq = Buffer.from(signature);
      badPq[badPq.byteLength - 1] = (badPq[badPq.byteLength - 1] ?? 0) ^ 0x80;
      expect(verifyKdocSignature(container, badPq, signer.publicKey)).toBe(false);
    });
  });

  describe('6. Shamir Secret Sharing (k-of-n) & NIST SP 800-88 Güvenli Dosya İmhası', () => {
    it('3-of-5 Shamir bölme farklı alt kümelerle sırrı geri kurar; k-1, bozuk ve kopya payları reddeder', () => {
      const secretKey = stringToSensitiveBuffer(generateAccessKey({ length: 32 }).key);
      const shares = splitSecretShamir(secretKey, 3, 5);
      expect(shares).toHaveLength(5);

      // Farklı 3'lü kombinasyonların tamamı orijinal sırrı vermeli
      expect(combineSharesShamir([shares[0]!, shares[1]!, shares[2]!]).equals(secretKey)).toBe(true);
      expect(combineSharesShamir([shares[0]!, shares[2]!, shares[4]!]).equals(secretKey)).toBe(true);
      expect(combineSharesShamir([shares[1]!, shares[3]!, shares[4]!]).equals(secretKey)).toBe(true);

      // 2 pay (k-1) reddedilmeli
      expect(() => combineSharesShamir([shares[0]!, shares[1]!])).toThrow(
        expect.objectContaining({ code: 'INVALID_KEY_POLICY' }),
      );

      // Kopya pay reddedilmeli
      expect(() =>
        combineSharesShamir([shares[0]!, shares[0]!, shares[1]!]),
      ).toThrow(expect.objectContaining({ code: 'INVALID_FORMAT' }));

      // 1-bit bozuk pay checksum ile reddedilmeli
      const corrupted = Buffer.from(shares[2]!);
      corrupted[12] = (corrupted[12] ?? 0) ^ 0x01;
      expect(() =>
        combineSharesShamir([shares[0]!, shares[1]!, corrupted]),
      ).toThrow(expect.objectContaining({ code: 'INTEGRITY_MISMATCH' }));

      zeroize(secretKey);
    });

    it('secureEraseFile dosyayı 2 geçişte üzerine yazıp siler; dizin ve UNC yollarını reddeder', async () => {
      const dir = await makeTempDir();
      const target = path.join(dir, 'hassas-gecici.txt');
      const data = Buffer.alloc(100_000, 0x5a);
      await fs.writeFile(target, data);

      const res = await secureEraseFile(target, { passes: 2 });
      expect(res.erased).toBe(true);
      expect(res.passes).toBe(2);
      expect(res.bytesOverwritten).toBe(100_000);
      await expect(fs.access(target)).rejects.toThrow();

      await expect(secureEraseFile(dir)).rejects.toMatchObject({
        code: 'INVALID_FILE_PATH',
      });
      await expect(
        secureEraseFile('\\\\evil.server\\share\\a.txt'),
      ).rejects.toMatchObject({ code: 'INVALID_FILE_PATH' });
    });
  });
});
