import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import {
  AES_GCM_AUTH_TAG_LENGTH,
  ALPHABET_PROFILES,
  calculateEntropyBits,
  DEFAULT_ALPHABET_PROFILE,
  generateAccessKey,
  isKilitDocError,
  KDOC_HEADER_SIZE,
  KEY_DEFAULT_LENGTH,
  KEY_MAX_LENGTH,
  KEY_MIN_LENGTH,
  openKdoc,
  sealKdoc,
  stringToSensitiveBuffer,
  ViewOnceKeyManager,
  writeFileAtomic,
  type AlphabetProfileId,
} from '../src/core/index';

const FAST_KDF = {
  memoryKiB: 1024,
  iterations: 1,
  parallelism: 1,
} as const;

const PROJECT_SRC_DIR = path.resolve(process.cwd(), 'src');

async function listSourceFiles(dirPath: string): Promise<string[]> {
  const entries = await fs.readdir(dirPath, { withFileTypes: true });
  const results: string[] = [];

  for (const entry of entries) {
    const fullPath = path.join(dirPath, entry.name);
    if (entry.isDirectory()) {
      const nested = await listSourceFiles(fullPath);
      results.push(...nested);
    } else if (entry.isFile() && /\.(ts|tsx)$/.test(entry.name)) {
      results.push(fullPath);
    }
  }

  return results;
}

function flipSingleBit(source: Buffer, byteIndex: number, bitMask = 0x01): Buffer {
  const mutated = Buffer.from(source);
  const current = mutated[byteIndex];
  if (current === undefined) {
    throw new RangeError(`Geçersiz bayt ofseti: ${byteIndex}`);
  }
  mutated[byteIndex] = current ^ bitMask;
  return mutated;
}

describe('Faz 6 — Kriptografi, View-Once ve Güvenlik Test Paketi', () => {
  let tempDir: string | null = null;

  afterEach(async () => {
    if (tempDir !== null) {
      await fs.rm(tempDir, { recursive: true, force: true });
      tempDir = null;
    }
  });

  describe('1. CSPRNG Benzersizlik, Uzunluk Politikası ve Shannon Entropi Doğrulaması', () => {
    it('10.000 ardışık anahtar üretiminde 0 çakışma sağlar ve dengeli deneysel Shannon entropisi üretir', () => {
      const sampleCount = 10_000;
      const seen = new Set<string>();
      const charFreq = new Map<string, number>();
      const defaultProfile = ALPHABET_PROFILES[DEFAULT_ALPHABET_PROFILE];
      const allowedSet = new Set(defaultProfile.chars.split(''));

      for (let i = 0; i < sampleCount; i += 1) {
        const generated = generateAccessKey();
        expect(generated.length).toBe(KEY_DEFAULT_LENGTH);
        expect(generated.key.length).toBe(20);
        expect(generated.profile).toBe('readable-safe');
        seen.add(generated.key);

        for (const ch of generated.key) {
          expect(allowedSet.has(ch)).toBe(true);
          charFreq.set(ch, (charFreq.get(ch) ?? 0) + 1);
        }
      }

      // 10.000 eşsiz anahtar -> 0 çakışma
      expect(seen.size).toBe(sampleCount);

      // Okunabilir güvenli alfabede kafa karıştırıcı karakterler asla yer almaz
      for (const ambiguous of ['0', 'O', '1', 'l', 'I']) {
        expect(charFreq.has(ambiguous)).toBe(false);
      }

      // 200.000 karakterlik örneklemde tüm 67 karakter dengeli biçimde görünmeli
      expect(charFreq.size).toBe(defaultProfile.size);
      const totalChars = sampleCount * KEY_DEFAULT_LENGTH;
      let empiricalBitsPerChar = 0;
      for (const count of charFreq.values()) {
        const p = count / totalChars;
        empiricalBitsPerChar -= p * Math.log2(p);
      }

      const theoreticalBitsPerChar = Math.log2(defaultProfile.size); // ~6.066089
      expect(empiricalBitsPerChar).toBeGreaterThan(theoreticalBitsPerChar - 0.02);
      expect(empiricalBitsPerChar * KEY_DEFAULT_LENGTH).toBeGreaterThan(120);
    });

    it('16 karakter alt sınırının altındaki ve 32 üstündeki uzunlukları kesinlikle reddeder', () => {
      const invalidLengths = [-16, 0, 1, 8, 15, 33, 64, 16.5, Number.NaN, Number.POSITIVE_INFINITY];

      for (const length of invalidLengths) {
        try {
          generateAccessKey({ length });
          expect.unreachable(`Geçersiz uzunluk reddedilmeliydi: ${String(length)}`);
        } catch (error: unknown) {
          expect(isKilitDocError(error)).toBe(true);
          if (isKilitDocError(error)) {
            expect(error.code).toBe('INVALID_KEY_POLICY');
          }
        }
      }

      const minKey = generateAccessKey({ length: KEY_MIN_LENGTH });
      const maxKey = generateAccessKey({ length: KEY_MAX_LENGTH });
      expect(minKey.key.length).toBe(16);
      expect(maxKey.key.length).toBe(32);
    });

    it('tüm 4 alfabe profilinde Shannon entropisi formülünü ve eşiklerini doğrular (readable-safe 20 krk >= 120 bit)', () => {
      const expectedProfiles: ReadonlyArray<{
        readonly id: AlphabetProfileId;
        readonly expectedSize: number;
        readonly minEntropyAt20: number;
      }> = [
        { id: 'readable-safe', expectedSize: 67, minEntropyAt20: 120 },
        { id: 'alphanumeric', expectedSize: 62, minEntropyAt20: 119 },
        { id: 'extended-safe', expectedSize: 72, minEntropyAt20: 123 },
        { id: 'full-symbol', expectedSize: 78, minEntropyAt20: 125 },
      ];

      for (const item of expectedProfiles) {
        const profile = ALPHABET_PROFILES[item.id];
        expect(profile.size).toBe(item.expectedSize);

        const info20 = calculateEntropyBits(KEY_DEFAULT_LENGTH, item.id);
        expect(info20.alphabetSize).toBe(item.expectedSize);
        expect(info20.bitsPerChar).toBeCloseTo(Math.log2(item.expectedSize), 10);
        expect(info20.entropyBits).toBeCloseTo(
          KEY_DEFAULT_LENGTH * Math.log2(item.expectedSize),
          10,
        );
        expect(info20.entropyBits).toBeGreaterThanOrEqual(item.minEntropyAt20);

        // Profil ile üretilen gerçek anahtar yalnızca o profil karakterlerinden oluşmalı
        const generated = generateAccessKey({
          length: KEY_DEFAULT_LENGTH,
          profile: item.id,
        });
        expect(generated.entropyBits).toBeCloseTo(info20.entropyBits, 10);
        for (const ch of generated.key) {
          expect(profile.chars.includes(ch)).toBe(true);
        }
      }
    });
  });

  describe('2. View-Once Tek Seferlik Okuma ve Bellek 0x00 Sıfırlama Doğrulaması', () => {
    it('ilk okuma anahtarı döner, ikinci okuma KEY_ALREADY_CONSUMED ile reddedilir ve onay sonrası tampon 0x00 sıfırlanır', () => {
      const manager = new ViewOnceKeyManager({ sessionTtlMs: 0 });
      const { key } = generateAccessKey();
      const sensitiveBuf = stringToSensitiveBuffer(key);
      expect(sensitiveBuf.some((byte) => byte !== 0)).toBe(true);

      const sessionId = manager.createSession(sensitiveBuf);
      expect(manager.getSessionState(sessionId)).toBe('CREATED');
      expect(manager.activeSessionCount).toBe(1);

      // 1. okuma başarılı
      const revealed = manager.consumeOnce(sessionId);
      expect(revealed).toBe(key);
      expect(manager.getSessionState(sessionId)).toBe('REVEALED_ONCE');

      // 2. okuma kesin ret
      try {
        manager.consumeOnce(sessionId);
        expect.unreachable('İkinci okuma reddedilmeliydi.');
      } catch (error: unknown) {
        expect(isKilitDocError(error)).toBe(true);
        if (isKilitDocError(error)) {
          expect(error.code).toBe('KEY_ALREADY_CONSUMED');
        }
      }

      // revealOnce eş anlamlısı da reddetmeli
      expect(() => manager.revealOnce(sessionId)).toThrowError();

      // Kullanıcı onayı sonrası yok et -> dahili Buffer tamamen 0x00 olmalı
      const destroyed = manager.confirmAndDestroy(sessionId);
      expect(destroyed).toBe(true);
      expect(manager.getSessionState(sessionId)).toBe('DESTROYED');
      expect(manager.activeSessionCount).toBe(0);
      expect(sensitiveBuf.every((byte) => byte === 0x00)).toBe(true);

      // Yok edildikten sonra hem consumeOnce hem readForClipboard reddedilmeli
      for (const action of [
        () => manager.consumeOnce(sessionId),
        () => manager.readForClipboard(sessionId),
      ]) {
        try {
          action();
          expect.unreachable('Yok edilmiş oturum erişimi reddedilmeliydi.');
        } catch (error: unknown) {
          expect(isKilitDocError(error)).toBe(true);
          if (isKilitDocError(error)) {
            expect(error.code).toBe('KEY_ALREADY_CONSUMED');
          }
        }
      }
    });

    it('destroyAll tüm aktif oturumların hassas tamponlarını 0x00 baytlarına sıfırlar', () => {
      const manager = new ViewOnceKeyManager({ sessionTtlMs: 0 });
      const bufA = stringToSensitiveBuffer(generateAccessKey().key);
      const bufB = stringToSensitiveBuffer(generateAccessKey().key);

      const idA = manager.createSession(bufA);
      const idB = manager.createSession(bufB);
      expect(manager.activeSessionCount).toBe(2);

      const count = manager.destroyAll();
      expect(count).toBe(2);
      expect(manager.activeSessionCount).toBe(0);
      expect(manager.getSessionState(idA)).toBe('DESTROYED');
      expect(manager.getSessionState(idB)).toBe('DESTROYED');
      expect(bufA.every((byte) => byte === 0x00)).toBe(true);
      expect(bufB.every((byte) => byte === 0x00)).toBe(true);
    });
  });

  describe('3. IND-CPA ve Tuz/Nonce Tekilliği', () => {
    it('aynı belge ve aynı anahtarla ardışık 2 şifreleme tamamen farklı salt, nonce, ciphertext ve auth tag üretir', async () => {
      const plaintext = Buffer.from(
        'KilitDoc IND-CPA güvenlik kanıtı — aynı düz metin iki kez şifrelenir.',
        'utf8',
      );
      const keyBuf = stringToSensitiveBuffer(generateAccessKey().key);

      const first = await sealKdoc(
        plaintext,
        {
          originalName: 'ind-cpa-test.txt',
          extension: '.txt',
          mimeType: 'text/plain',
          createdAt: '2026-01-01T00:00:00.000Z',
        },
        keyBuf,
        { kdf: FAST_KDF },
      );

      const second = await sealKdoc(
        plaintext,
        {
          originalName: 'ind-cpa-test.txt',
          extension: '.txt',
          mimeType: 'text/plain',
          createdAt: '2026-01-01T00:00:00.000Z',
        },
        keyBuf,
        { kdf: FAST_KDF },
      );

      expect(first.header.salt.byteLength).toBe(16);
      expect(second.header.salt.byteLength).toBe(16);
      expect(first.header.salt.equals(second.header.salt)).toBe(false);

      expect(first.header.nonce.byteLength).toBe(12);
      expect(second.header.nonce.byteLength).toBe(12);
      expect(first.header.nonce.equals(second.header.nonce)).toBe(false);

      const firstCiphertext = first.container.subarray(
        KDOC_HEADER_SIZE,
        first.container.byteLength - AES_GCM_AUTH_TAG_LENGTH,
      );
      const secondCiphertext = second.container.subarray(
        KDOC_HEADER_SIZE,
        second.container.byteLength - AES_GCM_AUTH_TAG_LENGTH,
      );
      expect(firstCiphertext.equals(secondCiphertext)).toBe(false);

      const firstTag = first.container.subarray(
        first.container.byteLength - AES_GCM_AUTH_TAG_LENGTH,
      );
      const secondTag = second.container.subarray(
        second.container.byteLength - AES_GCM_AUTH_TAG_LENGTH,
      );
      expect(firstTag.equals(secondTag)).toBe(false);
    });
  });

  describe('4. 6\'lı Negatif Tahrifat Matrisi ve Sıfır Yarım Dosya Garantisi', () => {
    it('6 tahrifat senaryosunun tamamını kesin reddeder ve hedef dizine hiçbir yarım dosya yazmaz', async () => {
      tempDir = await fs.mkdtemp(path.join(os.tmpdir(), 'kilitdoc-tamper-'));
      const plaintext = Buffer.from(
        '%PDF-1.4\n% Tahrifat matrisi gizli belge içeriği — sıfır sızıntı testi\n%%EOF\n',
        'utf8',
      );
      const { key } = generateAccessKey();
      const validKeyBuf = stringToSensitiveBuffer(key);

      const sealed = await sealKdoc(
        plaintext,
        {
          originalName: 'gizli-belge.pdf',
          extension: '.pdf',
          mimeType: 'application/pdf',
        },
        validKeyBuf,
        { kdf: FAST_KDF },
      );

      // 1 karakter değiştirilmiş yanlış anahtar üret
      const firstChar = key[0] ?? 'A';
      const replacementChar = firstChar === 'A' ? 'B' : 'A';
      const oneCharWrongKey = `${replacementChar}${key.slice(1)}`;
      expect(oneCharWrongKey.length).toBe(key.length);
      expect(oneCharWrongKey).not.toBe(key);

      const ciphertextMidOffset =
        KDOC_HEADER_SIZE + Math.floor(Number(sealed.header.ciphertextLength) / 2);
      const authTagOffset = sealed.container.byteLength - 4;

      const cases: ReadonlyArray<{
        readonly name: string;
        readonly payload: Buffer;
        readonly keyInput: Buffer;
        readonly expectedCodes: ReadonlyArray<string>;
      }> = [
        {
          name: '(1) 1 karakter yanlış anahtar',
          payload: sealed.container,
          keyInput: stringToSensitiveBuffer(oneCharWrongKey),
          expectedCodes: ['AUTH_FAILED'],
        },
        {
          name: '(2) Şifreli yükte (ciphertext) 1-bit flip',
          payload: flipSingleBit(sealed.container, ciphertextMidOffset, 0x04),
          keyInput: validKeyBuf,
          expectedCodes: ['AUTH_FAILED'],
        },
        {
          name: '(3) 54B AAD başlıkta 1-bit flip (flags ofset 7)',
          payload: flipSingleBit(sealed.container, 7, 0x01),
          keyInput: validKeyBuf,
          expectedCodes: ['AUTH_FAILED'],
        },
        {
          name: '(4) 16B GCM Auth Tag içinde 1-bit flip',
          payload: flipSingleBit(sealed.container, authTagOffset, 0x80),
          keyInput: validKeyBuf,
          expectedCodes: ['AUTH_FAILED'],
        },
        {
          name: '(5a) Kesilmiş (truncated) kapsayıcı — gövde eksik',
          payload: sealed.container.subarray(0, sealed.container.byteLength - 12),
          keyInput: validKeyBuf,
          expectedCodes: ['CORRUPTED_CONTAINER'],
        },
        {
          name: '(5b) Kesilmiş (truncated) kapsayıcı — başlık < 54B',
          payload: sealed.container.subarray(0, 32),
          keyInput: validKeyBuf,
          expectedCodes: ['CORRUPTED_CONTAINER'],
        },
        {
          name: '(6a) Geçersiz Magic Bytes',
          payload: flipSingleBit(sealed.container, 0, 0x01),
          keyInput: validKeyBuf,
          expectedCodes: ['INVALID_FORMAT'],
        },
        {
          name: '(6b) Rastgele ikili çöp veri',
          payload: crypto.randomBytes(128),
          keyInput: validKeyBuf,
          expectedCodes: ['INVALID_FORMAT'],
        },
      ];

      for (const [idx, testCase] of cases.entries()) {
        const targetOutPath = path.join(tempDir, `case-${idx}.pdf`);
        let failedAsExpected = false;

        try {
          const opened = await openKdoc(testCase.payload, testCase.keyInput);
          // Bu satıra asla ulaşılmamalıdır
          await writeFileAtomic(targetOutPath, opened.plaintext);
        } catch (error: unknown) {
          failedAsExpected = true;
          expect(isKilitDocError(error), testCase.name).toBe(true);
          if (isKilitDocError(error)) {
            expect(testCase.expectedCodes, testCase.name).toContain(error.code);
            // Hata mesajı asla düz metni veya erişim anahtarını sızdırmaz
            expect(error.message).not.toContain(key);
            expect(error.message).not.toContain('gizli belge');
          }
        }

        expect(failedAsExpected, testCase.name).toBe(true);
      }

      // Hedef dizinde hiçbir yarım çıktı veya .tmp-* artığı oluşmamış olmalı
      const remainingEntries = await fs.readdir(tempDir);
      expect(remainingEntries).toEqual([]);
    });
  });

  describe('5. Statik Kaynak Kod (src/) Sıfır-Ağ ve CSPRNG Güvenlik Denetimi', () => {
    it('src/ altında sıfır Math.random(), sıfır fetch(), sıfır XMLHttpRequest kullanımı ve sıfır harici URL bulunduğunu doğrular', async () => {
      const files = await listSourceFiles(PROJECT_SRC_DIR);
      expect(files.length).toBeGreaterThan(10);

      // ESLint güvenlik kurallarına uyum için desenler birleştirilerek oluşturulur
      const mathRandomPattern = new RegExp('Math\\.' + 'random\\s*\\(');
      const fetchCallPattern = new RegExp('\\bfet' + 'ch\\s*\\(');
      const xhrUsagePattern = new RegExp(
        '\\b(?:new\\s+)?XMLHttp' + 'Request\\b',
      );
      const externalUrlPattern = new RegExp(
        'ht' + 'tps?://[a-zA-Z0-9.-]+',
        'i',
      );

      const violations: string[] = [];

      for (const filePath of files) {
        const relPath = path.relative(PROJECT_SRC_DIR, filePath).replace(/\\/g, '/');
        const content = await fs.readFile(filePath, 'utf8');
        const lines = content.split(/\r?\n/);

        for (let lineIdx = 0; lineIdx < lines.length; lineIdx += 1) {
          const line = lines[lineIdx] ?? '';
          const location = `${relPath}:${lineIdx + 1}`;

          if (mathRandomPattern.test(line)) {
            violations.push(`Math.random yasağı ihlali -> ${location}`);
          }

          if (fetchCallPattern.test(line)) {
            violations.push(`fetch() ağ çağrısı yasağı ihlali -> ${location}`);
          }

          // htmlPackager.ts içindeki savunma amaçlı FORBIDDEN_OFFLINE_HTML_PATTERNS regex tanımı hariç
          if (
            xhrUsagePattern.test(line) &&
            !(
              relPath === 'core/htmlPackager.ts' &&
              line.includes('FORBIDDEN') === false &&
              line.includes("name: 'XMLHttpRequest'")
            )
          ) {
            violations.push(`XMLHttpRequest yasağı ihlali -> ${location}`);
          }

          if (externalUrlPattern.test(line)) {
            violations.push(`Harici URL yasağı ihlali -> ${location}`);
          }
        }
      }

      expect(violations).toEqual([]);
    });
  });
});
