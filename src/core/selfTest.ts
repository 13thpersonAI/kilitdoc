import {
  AES_GCM_AUTH_TAG_LENGTH,
  decryptCascadeAesChaCha,
  encryptCascadeAesChaCha,
  generateNonce,
} from './cipher.js';
import {
  KDOC_CIPHER_CASCADE_AES_CHACHA,
  KDOC_HEADER_SIZE,
  KDOC_VERSION_2,
  openKdoc,
  sealKdoc,
} from './container.js';
import { isKilitDocError } from './errors.js';
import {
  deriveKeyArgon2id,
  deriveSubkeysHkdfSha512,
  generateKeyfileBytes,
  generateSalt,
  type Argon2idParams,
} from './kdf.js';
import { generateAccessKey } from './keygen.js';
import { stringToSensitiveBuffer, zeroize } from './memory.js';
import {
  PADME_MIN_FLOOR,
  padPayloadBytes,
  unpadPayloadBytes,
} from './padding.js';

export interface CryptoSelfTestCheck {
  readonly id: string;
  readonly name: string;
  readonly passed: boolean;
  readonly durationMs: number;
  readonly detail: string;
}

export interface CryptoSelfTestReport {
  readonly passed: boolean;
  readonly totalDurationMs: number;
  readonly timestamp: string;
  readonly checks: ReadonlyArray<CryptoSelfTestCheck>;
}

/**
 * Öz-denetimin Electron BoringSSL dahil her ortamda < 500 ms içinde tamamlanması için
 * RFC 9106 uyumlu hızlı KAT parametresi (m=4096 KiB, t=2, p=1).
 */
const SELF_TEST_KDF_PARAMS: Readonly<Argon2idParams> = Object.freeze({
  memoryKiB: 4096,
  iterations: 2,
  parallelism: 1,
  dkLen: 32,
});

async function runSingleCheck(
  id: string,
  name: string,
  fn: () => Promise<string> | string,
): Promise<CryptoSelfTestCheck> {
  const start = performance.now();
  try {
    const detail = await fn();
    const durationMs = Math.round((performance.now() - start) * 100) / 100;
    return {
      id,
      name,
      passed: true,
      durationMs,
      detail,
    };
  } catch (error: unknown) {
    const durationMs = Math.round((performance.now() - start) * 100) / 100;
    const message =
      error instanceof Error ? error.message : 'Bilinmeyen öz-denetim hatası.';
    return {
      id,
      name,
      passed: false,
      durationMs,
      detail: message,
    };
  }
}

/**
 * Canlı Kriptografi Öz-Denetim Motoru (KAT Self-Test).
 * 6 gerçek kriptografik kontrolü çalışma anında yürütür ve raporlar.
 */
export async function runCryptoSelfTest(): Promise<CryptoSelfTestReport> {
  const totalStart = performance.now();
  const checks: CryptoSelfTestCheck[] = [];

  // 1. CSPRNG Benzersizlik & Entropi
  checks.push(
    await runSingleCheck(
      'csprng-entropy',
      'CSPRNG Benzersizlik & Entropi',
      () => {
        const sampleCount = 100;
        const uniqueKeys = new Set<string>();
        let minEntropy = Number.POSITIVE_INFINITY;

        for (let i = 0; i < sampleCount; i += 1) {
          const generated = generateAccessKey({ length: 20 });
          if (generated.key.length !== 20) {
            throw new Error('Üretilen anahtar beklenen 20 karakter uzunluğunda değil.');
          }
          if (generated.entropyBits < minEntropy) {
            minEntropy = generated.entropyBits;
          }
          uniqueKeys.add(generated.key);
        }

        if (uniqueKeys.size !== sampleCount) {
          throw new Error(
            `CSPRNG çakışma saptandı (${uniqueKeys.size}/${sampleCount}).`,
          );
        }
        if (minEntropy < 120) {
          throw new Error(
            `Entropi 120 bit eşiğinin altında (${minEntropy.toFixed(2)} bit).`,
          );
        }

        return `${sampleCount} benzersiz 20-krk anahtar, 0 çakışma, ${minEntropy.toFixed(2)} bit entropi.`;
      },
    ),
  );

  // 2. Argon2id (RFC 9106) + HKDF-SHA-512 Deterministik Anahtar Türetme & Ayrıştırma
  checks.push(
    await runSingleCheck(
      'argon2id-hkdf',
      'Argon2id (RFC 9106) + HKDF-SHA-512 Anahtar Türetme & Ayrıştırma',
      async () => {
        const password = stringToSensitiveBuffer('KilitDoc-KAT-V2-Check!');
        const fixedSalt = Buffer.from(
          '101112131415161718191a1b1c1d1e1f',
          'hex',
        );
        const otherSalt = generateSalt();

        let dk1: Buffer | null = null;
        let dk2: Buffer | null = null;
        let dkOther: Buffer | null = null;
        let subA: Buffer | null = null;
        let subB: Buffer | null = null;

        try {
          dk1 = await deriveKeyArgon2id(password, fixedSalt, SELF_TEST_KDF_PARAMS);
          dk2 = await deriveKeyArgon2id(password, fixedSalt, SELF_TEST_KDF_PARAMS);
          if (dk1.byteLength !== 32 || !dk1.equals(dk2)) {
            throw new Error('Argon2id deterministik türetme doğrulaması başarısız.');
          }

          dkOther = await deriveKeyArgon2id(
            password,
            otherSalt,
            SELF_TEST_KDF_PARAMS,
          );
          if (dk1.equals(dkOther)) {
            throw new Error('Farklı tuz (salt) ile aynı anahtar üretildi.');
          }

          subA = deriveSubkeysHkdfSha512(
            dk1,
            fixedSalt,
            'kilitdoc-selftest-domain-a',
            32,
          );
          subB = deriveSubkeysHkdfSha512(
            dk1,
            fixedSalt,
            'kilitdoc-selftest-domain-b',
            32,
          );
          if (subA.byteLength !== 32 || subB.byteLength !== 32 || subA.equals(subB)) {
            throw new Error('HKDF-SHA-512 alan ayrıştırma doğrulaması başarısız.');
          }

          return 'Argon2id deterministik 256-bit türetme + HKDF-SHA-512 alan ayrıştırma doğrulandı.';
        } finally {
          zeroize(password, dk1, dk2, dkOther, subA, subB);
        }
      },
    ),
  );

  // 3. AES-256-GCM + 54B AAD Mühürleme & Doğrulama
  checks.push(
    await runSingleCheck(
      'aes-256-gcm-aad',
      'AES-256-GCM + 54B AAD Mühürleme & Doğrulama',
      async () => {
        const keyBuf = stringToSensitiveBuffer(generateAccessKey().key);
        const payload = Buffer.from(
          'KilitDoc v2 Öz-Denetim AES-256-GCM + 54B AAD doğrulama yükü',
          'utf8',
        );

        let decrypted: Buffer | null = null;
        try {
          const sealed = await sealKdoc(
            payload,
            {
              originalName: 'kat-aes.txt',
              extension: '.txt',
              mimeType: 'text/plain',
            },
            keyBuf,
            {
              cipherMode: 'aes-256-gcm',
              kdfParams: SELF_TEST_KDF_PARAMS,
            },
          );

          if (sealed.container.byteLength < KDOC_HEADER_SIZE + AES_GCM_AUTH_TAG_LENGTH) {
            throw new Error('Kapsayıcı boyutu 54B başlık + 16B etiket alt sınırının altında.');
          }

          const opened = await openKdoc(sealed.container, keyBuf);
          decrypted = opened.plaintext;

          if (!decrypted.equals(payload)) {
            throw new Error('AES-256-GCM çözülen veri orijinal yük ile eşleşmedi.');
          }

          return `54B AAD + 128-bit GCM doğrulaması (${payload.byteLength}B tam döngü) başarılı.`;
        } finally {
          zeroize(keyBuf, decrypted);
        }
      },
    ),
  );

  // 4. Çift Kaskad (AES-256-GCM + ChaCha20-Poly1305) Çift AEAD Doğrulama
  checks.push(
    await runSingleCheck(
      'cascade-aead',
      'Çift Kaskad (AES-256-GCM + ChaCha20-Poly1305) Çift AEAD Doğrulama',
      async () => {
        const masterKey = generateKeyfileBytes(32);
        const salt = generateSalt();
        const nonce = generateNonce();
        const aad = Buffer.from('KILITDOC-V2-CASCADE-KAT-AAD-54B-HEADER-TEST', 'ascii');
        const payload = Buffer.from(
          'KilitDoc v2 Çift Kaskad (AES-256-GCM + ChaCha20-Poly1305) canlı doğrulama',
          'utf8',
        );
        const keyBuf = stringToSensitiveBuffer(generateAccessKey().key);

        let directDecrypted: Buffer | null = null;
        let containerDecrypted: Buffer | null = null;

        try {
          const enc = encryptCascadeAesChaCha(
            payload,
            masterKey,
            salt,
            nonce,
            aad,
          );
          if (enc.ciphertext.byteLength !== payload.byteLength + AES_GCM_AUTH_TAG_LENGTH) {
            throw new Error('Kaskad iç etiket boyutu beklenenden farklı.');
          }
          directDecrypted = decryptCascadeAesChaCha(
            enc.ciphertext,
            masterKey,
            salt,
            nonce,
            enc.authTag,
            aad,
          );
          if (!directDecrypted.equals(payload)) {
            throw new Error('Doğrudan kaskad çözme sonucu orijinal veriyle eşleşmedi.');
          }

          const sealed = await sealKdoc(
            payload,
            {
              originalName: 'kat-cascade.txt',
              extension: '.txt',
              mimeType: 'text/plain',
            },
            keyBuf,
            {
              cipherMode: 'cascade-aes-chacha',
              kdfParams: SELF_TEST_KDF_PARAMS,
            },
          );
          if (
            sealed.header.version !== KDOC_VERSION_2 ||
            sealed.header.cipherId !== KDOC_CIPHER_CASCADE_AES_CHACHA
          ) {
            throw new Error('Kaskad kapsayıcı başlığı v2 / cipherId=0x02 değil.');
          }

          const opened = await openKdoc(sealed.container, keyBuf);
          containerDecrypted = opened.plaintext;
          if (!containerDecrypted.equals(payload)) {
            throw new Error('Kaskad kapsayıcı çözme sonucu orijinal veriyle eşleşmedi.');
          }

          return 'AES-256-GCM (iç) + ChaCha20-Poly1305 (dış) çift AEAD + v2 kapsayıcı doğrulandı.';
        } finally {
          zeroize(masterKey, keyBuf, directDecrypted, containerDecrypted);
        }
      },
    ),
  );

  // 5. 1-Bit Tahrifat Reddi & Yanlış Anahtar Savunması
  checks.push(
    await runSingleCheck(
      'tamper-defense',
      '1-Bit Tahrifat Reddi & Yanlış Anahtar Savunması',
      async () => {
        const keyStr = generateAccessKey().key;
        const keyBuf = stringToSensitiveBuffer(keyStr);
        const altChar = keyStr[0] === 'A' ? 'B' : 'A';
        const wrongKeyBuf = stringToSensitiveBuffer(altChar + keyStr.slice(1));
        const payload = Buffer.from('KilitDoc tahrifat savunması testi', 'utf8');

        try {
          const { container } = await sealKdoc(
            payload,
            {
              originalName: 'kat-tamper.txt',
              extension: '.txt',
              mimeType: 'text/plain',
            },
            keyBuf,
            {
              cipherMode: 'cascade-aes-chacha',
              kdfParams: SELF_TEST_KDF_PARAMS,
            },
          );

          const assertAuthRejected = async (
            mutated: Buffer,
            testKey: Buffer,
            label: string,
          ): Promise<void> => {
            let rejected = false;
            try {
              const opened = await openKdoc(mutated, testKey);
              zeroize(opened.plaintext);
            } catch (err: unknown) {
              if (isKilitDocError(err) && err.code === 'AUTH_FAILED') {
                rejected = true;
              }
            }
            if (!rejected) {
              throw new Error(`${label} için AUTH_FAILED reddi tetiklenmedi.`);
            }
          };

          // AAD 1-bit flip (salt baytı ofset 20)
          const badAad = Buffer.from(container);
          badAad[20] = (badAad[20] ?? 0) ^ 0x01;
          await assertAuthRejected(badAad, keyBuf, '1-bit AAD tahrifatı');

          // Ciphertext 1-bit flip
          const badCipher = Buffer.from(container);
          badCipher[KDOC_HEADER_SIZE] = (badCipher[KDOC_HEADER_SIZE] ?? 0) ^ 0x01;
          await assertAuthRejected(badCipher, keyBuf, '1-bit şifreli yük tahrifatı');

          // Dış Auth Tag 1-bit flip
          const badTag = Buffer.from(container);
          const lastIdx = badTag.byteLength - 1;
          badTag[lastIdx] = (badTag[lastIdx] ?? 0) ^ 0x80;
          await assertAuthRejected(badTag, keyBuf, '1-bit Auth Tag tahrifatı');

          // 1 karakter yanlış anahtar
          await assertAuthRejected(container, wrongKeyBuf, '1-krk yanlış anahtar');

          return 'AAD, şifreli yük, Auth Tag (1-bit) ve 1-krk yanlış anahtar kesin AUTH_FAILED ile reddedildi.';
        } finally {
          zeroize(keyBuf, wrongKeyBuf);
        }
      },
    ),
  );

  // 6. PADME Boyut Gizleme + Keyfile 2FA Bağlama + Bellek Sıfırlama (0x00)
  checks.push(
    await runSingleCheck(
      'padme-keyfile-zeroize',
      'PADME Boyut Gizleme + Keyfile 2FA Bağlama + Bellek Sıfırlama (0x00)',
      async () => {
        const sample = Buffer.alloc(123, 0x5a);
        const padded = padPayloadBytes(sample);
        if (padded.byteLength !== PADME_MIN_FLOOR) {
          throw new Error(
            `PADME taban dolgusu beklenenden farklı (${padded.byteLength} != ${PADME_MIN_FLOOR}).`,
          );
        }
        const unpadded = unpadPayloadBytes(padded, sample.byteLength);
        if (!unpadded.equals(sample)) {
          throw new Error('PADME dolgu kaldırma orijinal baytları korumadı.');
        }

        const keyBuf = stringToSensitiveBuffer(generateAccessKey().key);
        const keyfile = generateKeyfileBytes(64);
        const wrongKeyfile = Buffer.from(keyfile);
        wrongKeyfile[0] = (wrongKeyfile[0] ?? 0) ^ 0xff;
        const sensitiveProbe = stringToSensitiveBuffer('SifirlanacakHassasTampon');

        let openedPlaintext: Buffer | null = null;
        try {
          const sealed = await sealKdoc(
            sample,
            {
              originalName: 'kat-2fa-padme.bin',
              extension: '.bin',
              mimeType: 'application/octet-stream',
            },
            keyBuf,
            {
              cipherMode: 'cascade-aes-chacha',
              enablePadding: true,
              keyfileBytes: keyfile,
              kdfParams: SELF_TEST_KDF_PARAMS,
            },
          );

          // Keyfile eksik -> KEYFILE_REQUIRED
          let missingRejected = false;
          try {
            const res = await openKdoc(sealed.container, keyBuf);
            zeroize(res.plaintext);
          } catch (err: unknown) {
            if (isKilitDocError(err) && err.code === 'KEYFILE_REQUIRED') {
              missingRejected = true;
            }
          }
          if (!missingRejected) {
            throw new Error('Eksik Keyfile için KEYFILE_REQUIRED fırlatılmadı.');
          }

          // Yanlış Keyfile -> AUTH_FAILED
          let wrongRejected = false;
          try {
            const res = await openKdoc(sealed.container, keyBuf, {
              keyfileBytes: wrongKeyfile,
            });
            zeroize(res.plaintext);
          } catch (err: unknown) {
            if (isKilitDocError(err) && err.code === 'AUTH_FAILED') {
              wrongRejected = true;
            }
          }
          if (!wrongRejected) {
            throw new Error('Yanlış Keyfile için AUTH_FAILED fırlatılmadı.');
          }

          // Doğru Keyfile -> tam eşleşme
          const opened = await openKdoc(sealed.container, keyBuf, {
            keyfileBytes: keyfile,
          });
          openedPlaintext = opened.plaintext;
          if (!openedPlaintext.equals(sample)) {
            throw new Error('Keyfile + PADME çözülen veri eşleşmedi.');
          }

          // Bellek sıfırlama kanıtı
          zeroize(sensitiveProbe);
          if (!sensitiveProbe.every((b) => b === 0x00)) {
            throw new Error('Bellek sıfırlama sonrası tampon 0x00 olmadı.');
          }

          return `PADME (${sample.byteLength}B -> ${PADME_MIN_FLOOR}B), Keyfile 2FA reddi/kabulü ve 0x00 sıfırlama doğrulandı.`;
        } finally {
          zeroize(
            padded,
            unpadded,
            keyBuf,
            keyfile,
            wrongKeyfile,
            sensitiveProbe,
            openedPlaintext,
          );
        }
      },
    ),
  );

  const totalDurationMs =
    Math.round((performance.now() - totalStart) * 100) / 100;
  const passed = checks.every((check) => check.passed);

  return {
    passed,
    totalDurationMs,
    timestamp: new Date().toISOString(),
    checks,
  };
}
