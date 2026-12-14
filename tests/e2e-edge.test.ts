import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import {
  buildDefaultKdocFileName,
  CANONICAL_OFFLINE_CSP,
  computeSha256Hex,
  extractKdocFromHtml,
  generateAccessKey,
  generateAnonymousKdocFileName,
  isKilitDocError,
  KDOC_HEADER_SIZE,
  openKdoc,
  packageToOfflineHtml,
  readValidatedDocumentFile,
  readValidatedKdocFile,
  resolveSafeOutputPath,
  sanitizeOutputFileName,
  sealKdoc,
  stringToSensitiveBuffer,
  validateDocumentContent,
  validateDocumentExtension,
  validateFileSize,
  writeFileAtomic,
} from '../src/core/index';
import {
  decryptKdocInBrowser,
  OfflineDecryptError,
  sanitizeDownloadFileName,
} from '../src/ui/offline-decryptor/decryptor';

const SAMPLES_DIR = path.resolve(process.cwd(), 'samples');
const CANONICAL_CSP_META = `<meta http-equiv="Content-Security-Policy" content="${CANONICAL_OFFLINE_CSP}">`;

const FAST_KDF = {
  memoryKiB: 1024,
  iterations: 1,
  parallelism: 1,
} as const;

const SAMPLE_DOCUMENTS = [
  {
    fileName: 'ornek-sozlesme.pdf',
    ext: '.pdf',
    mimeType: 'application/pdf',
    plainProbe: 'Sentetik Ornek Sozlesme',
  },
  {
    fileName: 'ornek-rapor.docx',
    ext: '.docx',
    mimeType:
      'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
    plainProbe: 'word/document.xml',
  },
  {
    fileName: 'ornek-not.txt',
    ext: '.txt',
    mimeType: 'text/plain',
    plainProbe: 'KD-SENTETIK-2026-001',
  },
  {
    fileName: 'ornek-tablo.csv',
    ext: '.csv',
    mimeType: 'text/csv',
    plainProbe: 'Sentetik İş İstasyonu',
  },
] as const;

describe('Faz 6 — Uçtan Uca Fonksiyonel, Uç Durum ve .kdoc ↔ .kdoc.html Çapraz Uyumluluk Testleri', () => {
  let tempDir: string | null = null;

  afterEach(async () => {
    if (tempDir !== null) {
      await fs.rm(tempDir, { recursive: true, force: true });
      tempDir = null;
    }
  });

  describe('1. Sentetik samples/ Belgelerinde Çoklu Format Uçtan Uca SHA-256 Doğrulaması', () => {
    it.each(SAMPLE_DOCUMENTS)(
      '$fileName için şifrele -> diske yaz -> oku -> çöz -> SHA-256 bayt-bayt eşleşme ve sıfır düz ad sızıntısı',
      async ({ fileName, ext, mimeType, plainProbe }) => {
        tempDir = await fs.mkdtemp(path.join(os.tmpdir(), 'kilitdoc-e2e-'));

        const samplePath = path.join(SAMPLES_DIR, fileName);
        const validated = await readValidatedDocumentFile(samplePath);
        expect(validated.name).toBe(fileName);
        expect(validated.ext).toBe(ext);
        expect(validated.mimeType).toBe(mimeType);
        expect(validated.size).toBeGreaterThan(0);

        const originalSha256 = computeSha256Hex(validated.buffer);
        const { key } = generateAccessKey();
        const keyBuf = stringToSensitiveBuffer(key);

        const sealed = await sealKdoc(
          validated.buffer,
          {
            originalName: validated.name,
            extension: validated.ext,
            mimeType: validated.mimeType,
          },
          keyBuf,
          { kdf: FAST_KDF },
        );

        // Şifreli kapsayıcı düz dosya adını veya düz içerik parçasını sızdırmamalı
        expect(sealed.container.includes(Buffer.from(fileName, 'utf8'))).toBe(false);
        expect(sealed.container.includes(Buffer.from(plainProbe, 'utf8'))).toBe(false);

        // Atomik olarak diske yaz ve geri oku
        const kdocPath = path.join(tempDir, `${path.parse(fileName).name}.kdoc`);
        await writeFileAtomic(kdocPath, sealed.container);

        const readBackKdoc = await readValidatedKdocFile(kdocPath);
        expect(readBackKdoc.ext).toBe('.kdoc');
        expect(readBackKdoc.buffer.equals(sealed.container)).toBe(true);

        const opened = await openKdoc(readBackKdoc.buffer, keyBuf);
        expect(opened.metadata.originalName).toBe(fileName);
        expect(opened.metadata.extension).toBe(ext);
        expect(opened.metadata.mimeType).toBe(mimeType);
        expect(opened.metadata.size).toBe(validated.size);
        expect(opened.metadata.sha256).toBe(originalSha256);

        // Çözülen belgeyi güvenli adla diske yaz ve diskten tekrar doğrulama yap
        const safeOutName = sanitizeOutputFileName(
          opened.metadata.originalName,
          'belge',
          opened.metadata.extension,
        );
        const outPath = resolveSafeOutputPath(tempDir, safeOutName);
        await writeFileAtomic(outPath, opened.plaintext);

        const restoredBytes = await fs.readFile(outPath);
        expect(computeSha256Hex(restoredBytes)).toBe(originalSha256);
        expect(restoredBytes.equals(validated.buffer)).toBe(true);
      },
    );
  });

  describe('2. Özel Uç Durumlar (Boş Dosya, Yasaklı Uzantılar, Türkçe/Unicode, Uzun Ad, Anonim Ad, Path Traversal)', () => {
    it('boş (0 bayt) dosyayı hem doğrulayıcıda hem disk okumasında EMPTY_FILE ile reddeder', async () => {
      tempDir = await fs.mkdtemp(path.join(os.tmpdir(), 'kilitdoc-empty-'));
      const emptyTxtPath = path.join(tempDir, 'bos-belge.txt');
      await fs.writeFile(emptyTxtPath, Buffer.alloc(0));

      expect(() => validateFileSize(0)).toThrowError();
      expect(() => validateDocumentContent('.txt', Buffer.alloc(0))).toThrowError();

      try {
        await readValidatedDocumentFile(emptyTxtPath);
        expect.unreachable('0 baytlık dosya reddedilmeliydi.');
      } catch (error: unknown) {
        expect(isKilitDocError(error)).toBe(true);
        if (isKilitDocError(error)) {
          expect(error.code).toBe('EMPTY_FILE');
        }
      }
    });

    it('desteklenmeyen ve çalıştırılabilir uzantıları (.exe, .bat, .ps1, .sh, .js, .png) UNSUPPORTED_FILE_TYPE ile reddeder', () => {
      const rejectedNames = [
        'payload.exe',
        'script.bat',
        'deploy.ps1',
        'run.sh',
        'bundle.js',
        'photo.png',
        'archive.zip',
      ];

      for (const name of rejectedNames) {
        try {
          validateDocumentExtension(name);
          expect.unreachable(`Uzantı reddedilmeliydi: ${name}`);
        } catch (error: unknown) {
          expect(isKilitDocError(error)).toBe(true);
          if (isKilitDocError(error)) {
            expect(error.code).toBe('UNSUPPORTED_FILE_TYPE');
          }
        }
      }
    });

    it('Türkçe/Unicode karakterli dosya adlarıyla (Çalışma_Raporu_Şubat_ĞÜİÖÇ.pdf vb.) kayıpsız gidiş-dönüş çalışır', async () => {
      tempDir = await fs.mkdtemp(path.join(os.tmpdir(), 'kilitdoc-tr-'));
      const samplePdfBytes = await fs.readFile(
        path.join(SAMPLES_DIR, 'ornek-sozlesme.pdf'),
      );
      const originalSha = computeSha256Hex(samplePdfBytes);

      const unicodeNames = [
        'Çalışma_Raporu_Şubat_ĞÜİÖÇ.pdf',
        'Şifreli_Sözleşme_2026_ğüşıöçİ.pdf',
      ];

      for (const unicodeName of unicodeNames) {
        const inputPath = path.join(tempDir, unicodeName);
        await fs.writeFile(inputPath, samplePdfBytes);

        const validated = await readValidatedDocumentFile(inputPath);
        expect(validated.name).toBe(unicodeName);

        const { key } = generateAccessKey();
        const keyBuf = stringToSensitiveBuffer(key);
        const sealed = await sealKdoc(
          validated.buffer,
          {
            originalName: validated.name,
            extension: validated.ext,
            mimeType: validated.mimeType,
          },
          keyBuf,
          { kdf: FAST_KDF },
        );

        // Kapsayıcı içinde Türkçe dosya adı düz metin olarak görünmemeli
        expect(sealed.container.includes(Buffer.from(unicodeName, 'utf8'))).toBe(false);

        const opened = await openKdoc(sealed.container, keyBuf);
        expect(opened.metadata.originalName).toBe(unicodeName);
        expect(computeSha256Hex(opened.plaintext)).toBe(originalSha);

        const safeName = sanitizeOutputFileName(
          opened.metadata.originalName,
          'belge',
          opened.metadata.extension,
        );
        expect(safeName).toBe(unicodeName);
      }
    });

    it('çok uzun dosya adlarını uzantıyı koruyarak güvenli uzunluğa kırpar ve uçtan uca taşır', async () => {
      const samplePdfBytes = await fs.readFile(
        path.join(SAMPLES_DIR, 'ornek-sozlesme.pdf'),
      );
      const veryLongName = `${'cok_uzun_rapor_adi_'.repeat(14)}son.pdf`;
      expect(veryLongName.length).toBeGreaterThan(250);

      const sanitized = sanitizeOutputFileName(veryLongName, 'belge', '.pdf');
      expect(sanitized.length).toBeLessThanOrEqual(180);
      expect(sanitized.endsWith('.pdf')).toBe(true);

      const { key } = generateAccessKey();
      const keyBuf = stringToSensitiveBuffer(key);
      const sealed = await sealKdoc(
        samplePdfBytes,
        {
          originalName: veryLongName,
          extension: '.pdf',
          mimeType: 'application/pdf',
        },
        keyBuf,
        { kdf: FAST_KDF },
      );

      const opened = await openKdoc(sealed.container, keyBuf);
      expect(opened.metadata.originalName).toBe(veryLongName);
      expect(opened.plaintext.equals(samplePdfBytes)).toBe(true);

      tempDir = await fs.mkdtemp(path.join(os.tmpdir(), 'kilitdoc-long-'));
      const outPath = resolveSafeOutputPath(tempDir, sanitized);
      await writeFileAtomic(outPath, opened.plaintext);
      const readBack = await fs.readFile(outPath);
      expect(readBack.equals(samplePdfBytes)).toBe(true);
    });

    it('anonim dış ad (belge_<6-hex>.kdoc) üretir ve çözme sonrası orijinal dosya adını kayıpsız geri kazanır', async () => {
      tempDir = await fs.mkdtemp(path.join(os.tmpdir(), 'kilitdoc-anon-'));
      const samplePdfPath = path.join(SAMPLES_DIR, 'ornek-sozlesme.pdf');
      const validated = await readValidatedDocumentFile(samplePdfPath);

      const anonKdocName = generateAnonymousKdocFileName('.kdoc');
      const anonHtmlName = generateAnonymousKdocFileName('.kdoc.html');
      const builtAnonKdoc = buildDefaultKdocFileName(
        'gizli_ihale_teklifi.pdf',
        true,
        'kdoc',
      );

      expect(anonKdocName).toMatch(/^belge_[0-9a-f]{6}\.kdoc$/);
      expect(anonHtmlName).toMatch(/^belge_[0-9a-f]{6}\.kdoc\.html$/);
      expect(builtAnonKdoc).toMatch(/^belge_[0-9a-f]{6}\.kdoc$/);
      expect(builtAnonKdoc).not.toContain('gizli_ihale_teklifi');

      const { key } = generateAccessKey();
      const keyBuf = stringToSensitiveBuffer(key);
      const sealed = await sealKdoc(
        validated.buffer,
        {
          originalName: 'Gizli_Ihale_Dosyasi_2026.pdf',
          extension: '.pdf',
          mimeType: 'application/pdf',
        },
        keyBuf,
        { kdf: FAST_KDF },
      );

      const anonPath = resolveSafeOutputPath(tempDir, builtAnonKdoc);
      await writeFileAtomic(anonPath, sealed.container);

      const diskKdoc = await readValidatedKdocFile(anonPath);
      expect(diskKdoc.name).toBe(builtAnonKdoc);
      expect(
        diskKdoc.buffer.includes(Buffer.from('Gizli_Ihale_Dosyasi_2026', 'utf8')),
      ).toBe(false);

      const opened = await openKdoc(diskKdoc.buffer, keyBuf);
      expect(opened.metadata.originalName).toBe('Gizli_Ihale_Dosyasi_2026.pdf');
      expect(opened.plaintext.equals(validated.buffer)).toBe(true);
    });

    it('path traversal (../../evil.pdf, Windows yolları ve CON cihaz adı) saldırılarını hedef dizin içinde hapseder', async () => {
      tempDir = await fs.mkdtemp(path.join(os.tmpdir(), 'kilitdoc-traversal-'));
      const parentDir = path.dirname(tempDir);

      // Doğrudan resolveSafeOutputPath kötü niyetli yol bileşenini reddetmeli
      for (const rawTraversal of ['../../evil.pdf', '..\\..\\evil.pdf', 'sub/evil.pdf']) {
        try {
          resolveSafeOutputPath(tempDir, rawTraversal);
          expect.unreachable(`Path traversal reddedilmeliydi: ${rawTraversal}`);
        } catch (error: unknown) {
          expect(isKilitDocError(error)).toBe(true);
          if (isKilitDocError(error)) {
            expect(error.code).toBe('INVALID_FILE_PATH');
          }
        }
      }

      // Kapsayıcı üst verisinde ../../evil.pdf gelse dahi temizlenip hedef dizin içine hapsedilmeli
      const sampleBytes = await fs.readFile(path.join(SAMPLES_DIR, 'ornek-not.txt'));
      const { key } = generateAccessKey();
      const keyBuf = stringToSensitiveBuffer(key);
      const sealed = await sealKdoc(
        sampleBytes,
        {
          originalName: '../../evil.pdf',
          extension: '.pdf',
          mimeType: 'application/pdf',
        },
        keyBuf,
        { kdf: FAST_KDF },
      );

      const opened = await openKdoc(sealed.container, keyBuf);
      const sanitizedDesktop = sanitizeOutputFileName(
        opened.metadata.originalName,
        'belge',
        '.pdf',
      );
      const sanitizedBrowser = sanitizeDownloadFileName(
        opened.metadata.originalName,
        '.pdf',
      );

      expect(sanitizedDesktop).toBe('evil.pdf');
      expect(sanitizedBrowser).toBe('evil.pdf');
      expect(sanitizedDesktop).not.toContain('..');
      expect(sanitizedDesktop).not.toContain('/');
      expect(sanitizedDesktop).not.toContain('\\');

      const resolvedSafe = resolveSafeOutputPath(tempDir, sanitizedDesktop);
      expect(path.dirname(resolvedSafe)).toBe(path.resolve(tempDir));
      expect(path.dirname(resolvedSafe)).not.toBe(path.resolve(parentDir));

      // Windows cihaz adı ve geri-eğik çizgi kombinasyonları
      expect(sanitizeOutputFileName('..\\..\\Windows\\System32\\CON.pdf')).toBe(
        'doc_CON.pdf',
      );
      expect(sanitizeOutputFileName('NUL.txt')).toBe('doc_NUL.txt');
      expect(sanitizeDownloadFileName('..\\..\\PRN.docx')).toBe('doc_PRN.docx');
    });
  });

  describe('3. .kdoc ↔ .kdoc.html Çapraz Uyumluluk Testi (PDF ve DOCX)', () => {
    const crossCompatSamples = [
      {
        fileName: 'ornek-sozlesme.pdf',
        ext: '.pdf',
        mimeType: 'application/pdf',
      },
      {
        fileName: 'ornek-rapor.docx',
        ext: '.docx',
        mimeType:
          'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
      },
    ] as const;

    it.each(crossCompatSamples)(
      '$fileName masaüstü çekirdeğinde şifrelenip .kdoc.html paketlenir; hem masaüstü hem tarayıcı (@noble/hashes + SubtleCrypto) motoru birebir aynı SHA-256 belgesini çözer',
      async ({ fileName, ext, mimeType }) => {
        tempDir = await fs.mkdtemp(path.join(os.tmpdir(), 'kilitdoc-cross-'));
        const validated = await readValidatedDocumentFile(
          path.join(SAMPLES_DIR, fileName),
        );
        const originalSha256 = computeSha256Hex(validated.buffer);
        const { key } = generateAccessKey();
        const keyBuf = stringToSensitiveBuffer(key);

        const sealed = await sealKdoc(
          validated.buffer,
          {
            originalName: validated.name,
            extension: validated.ext,
            mimeType: validated.mimeType,
          },
          keyBuf,
          { kdf: FAST_KDF },
        );

        const htmlPackage = packageToOfflineHtml(sealed.container, {
          documentLabel: 'Sentetik Çapraz Uyumluluk Paketi',
        });

        // Katı CSP meta etiketi doğrulaması ve düz dosya adı sızıntısı olmaması
        expect(htmlPackage).toContain(CANONICAL_CSP_META);
        expect(htmlPackage).not.toContain(fileName);

        // Diske .kdoc.html olarak yaz
        const htmlPath = path.join(tempDir, `${path.parse(fileName).name}.kdoc.html`);
        await writeFileAtomic(htmlPath, Buffer.from(htmlPackage, 'utf8'));

        // (A) Masaüstü çekirdeği readValidatedKdocFile + openKdoc ile çöz
        const readBackHtmlAsKdoc = await readValidatedKdocFile(htmlPath);
        expect(readBackHtmlAsKdoc.ext).toBe('.kdoc.html');
        expect(readBackHtmlAsKdoc.buffer.equals(sealed.container)).toBe(true);

        const desktopOpened = await openKdoc(readBackHtmlAsKdoc.buffer, keyBuf);
        expect(desktopOpened.metadata.originalName).toBe(fileName);
        expect(desktopOpened.metadata.extension).toBe(ext);
        expect(desktopOpened.metadata.mimeType).toBe(mimeType);
        expect(computeSha256Hex(desktopOpened.plaintext)).toBe(originalSha256);

        // (B) Tarayıcı çevrimdışı çözücü (@noble/hashes argon2idAsync + Web Crypto SubtleCrypto) ile çöz
        const htmlFromDisk = await fs.readFile(htmlPath, 'utf8');
        const extractedKdoc = extractKdocFromHtml(htmlFromDisk);
        expect(Buffer.from(extractedKdoc).equals(sealed.container)).toBe(true);

        const browserOpened = await decryptKdocInBrowser(extractedKdoc, key);
        expect(browserOpened.metadata.originalName).toBe(fileName);
        expect(browserOpened.metadata.extension).toBe(ext);
        expect(browserOpened.metadata.mimeType).toBe(mimeType);
        expect(browserOpened.metadata.sha256).toBe(originalSha256);
        expect(browserOpened.safeFileName).toBe(fileName);
        expect(computeSha256Hex(browserOpened.plaintext)).toBe(originalSha256);
        expect(Buffer.from(browserOpened.plaintext).equals(validated.buffer)).toBe(
          true,
        );

        // (C) 1-bit bozulmuş .kdoc.html yükünü hem masaüstü hem tarayıcı motoru reddetmeli
        const tamperedBytes = Uint8Array.from(extractedKdoc);
        const tamperOffset = KDOC_HEADER_SIZE + 8;
        tamperedBytes[tamperOffset] = (tamperedBytes[tamperOffset] ?? 0) ^ 0x01;

        await expect(openKdoc(tamperedBytes, keyBuf)).rejects.toMatchObject({
          code: 'AUTH_FAILED',
        });

        try {
          await decryptKdocInBrowser(tamperedBytes, key);
          expect.unreachable('Bozulmuş .kdoc.html yükü tarayıcıda reddedilmeliydi.');
        } catch (error: unknown) {
          expect(error).toBeInstanceOf(OfflineDecryptError);
          if (error instanceof OfflineDecryptError) {
            expect(error.code).toBe('AUTH_FAILED');
          }
        }
      },
    );
  });
});
