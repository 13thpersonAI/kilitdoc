import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import type { IpcMainInvokeEvent } from 'electron';
import { afterEach, describe, expect, it } from 'vitest';
import {
  KDOC_CIPHER_CASCADE_AES_CHACHA,
  KDOC_HEADER_SIZE,
  KDOC_VERSION_2,
  VIEW_ONCE_MAX_ACTIVE_SESSIONS,
  ViewOnceKeyManager,
  assertLocalSafeFilePath,
  assertOfflineHtmlSecurity,
  extractKdocFromHtml,
  generateAccessKey,
  packageToOfflineHtml,
  parseKdocHeader,
  readKeyfileBytes,
  readValidatedDocumentFile,
  sanitizeDecryptedFileName,
  sealKdoc,
  stringToSensitiveBuffer,
  validateDocumentExtension,
  validateKdocExtension,
  writeFileAtomic,
  zeroize,
} from '../src/core/index.js';
import {
  rfc8439DecryptChaCha20Poly1305,
  rfc8439EncryptChaCha20Poly1305,
} from '../src/core/chacha20poly1305.js';
import { ClipboardGuard } from '../src/main/clipboardGuard.js';
import {
  ApprovedPathRegistry,
  registerIpcHandlers,
} from '../src/main/ipc.js';
import { RateLimiter } from '../src/main/rateLimiter.js';
import {
  isAllowedNavigationUrl,
  isAllowedRequestUrl,
  isTrustedSenderUrl,
  normalizeFileUrlToPath,
} from '../src/main/security.js';
import { IPC_CHANNELS } from '../src/shared/ipc-types.js';
import {
  decryptKdocInBrowser,
  sanitizeDownloadFileName,
} from '../src/ui/offline-decryptor/decryptor.js';
import { escapeInlineScriptContent } from '../src/ui/offline-decryptor/template.js';

const tempDirs: string[] = [];

async function makeTempDir(): Promise<string> {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'kilitdoc-sec-audit-'));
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

describe('KilitDoc Kapsamlı Güvenlik Denetimi — Savunma Regresyon Testleri', () => {
  describe('1. [YÜKSEK-1] Electron file:// kapsam kısıtlaması ve origin doğrulaması', () => {
    const uiDir =
      process.platform === 'win32'
        ? 'C:\\app\\dist\\ui'
        : '/app/dist/ui';
    const uiEntry = path.join(uiDir, 'index.html');
    const uiEntryUrl = pathToFileURL(uiEntry).href;
    const uiAssetUrl = pathToFileURL(path.join(uiDir, 'assets', 'app.js')).href;
    const outsideFileUrl =
      process.platform === 'win32'
        ? 'file:///C:/Users/victim/evil.html'
        : 'file:///tmp/victim/evil.html';
    const traversalUrl = pathToFileURL(
      path.join(uiDir, '..', 'main', 'index.cjs'),
    ).href;

    it('yalnızca dist/ui içindeki yerel file:// isteklerine ve birebir index.html navigasyonuna izin verir', () => {
      expect(isAllowedRequestUrl(uiEntryUrl, null, uiDir)).toBe(true);
      expect(isAllowedRequestUrl(uiAssetUrl, null, uiDir)).toBe(true);
      expect(isAllowedRequestUrl('data:image/svg+xml,<svg/>', null, uiDir)).toBe(true);

      // Kapsam dışı file://, traversal ve uzak host file:// kesin reddedilmeli
      expect(isAllowedRequestUrl(outsideFileUrl, null, uiDir)).toBe(false);
      expect(isAllowedRequestUrl(traversalUrl, null, uiDir)).toBe(false);
      expect(isAllowedRequestUrl('file://evil-host.invalid/share/x.html', null, uiDir)).toBe(false);
      expect(isAllowedRequestUrl('https://evil.invalid/script.js', null, uiDir)).toBe(false);
      expect(isAllowedRequestUrl('blob:null/1234', null, uiDir)).toBe(false);
      const scriptProto = 'java' + 'script:alert(1)';
      expect(isAllowedRequestUrl(scriptProto, null, uiDir)).toBe(false);

      expect(isAllowedNavigationUrl(uiEntryUrl, null, uiEntryUrl)).toBe(true);
      expect(isAllowedNavigationUrl(uiAssetUrl, null, uiEntryUrl)).toBe(false);
      expect(isAllowedNavigationUrl(outsideFileUrl, null, uiEntryUrl)).toBe(false);
      expect(isAllowedNavigationUrl('file://evil-host.invalid/index.html', null, uiEntryUrl)).toBe(false);

      expect(isTrustedSenderUrl(uiEntryUrl, null, uiEntryUrl)).toBe(true);
      expect(isTrustedSenderUrl(outsideFileUrl, null, uiEntryUrl)).toBe(false);
      expect(normalizeFileUrlToPath('file://evil-host.invalid/share/a.html')).toBeNull();
    });
  });

  describe('2. [YÜKSEK-2 & ORTA-3] UNC ağ yolu, NTFS ADS ve symlink/dizin engeli', () => {
    it('UNC, cihaz ad alanı ve NTFS Alternate Data Stream yollarını kesin reddeder', () => {
      const dangerousPaths = [
        '\\\\evil.server\\share\\doc.pdf',
        '//evil.server/share/doc.pdf',
        '\\\\?\\UNC\\evil.server\\share\\a.pdf',
        '\\\\.\\PhysicalDrive0',
        'C:\\dir\\payload.exe:fake.pdf',
        'C:\\dir\\doc.txt:$DATA',
        'C:\\dir\\file\0.pdf',
        'C:\\dir\\file\n.pdf',
      ];

      for (const badPath of dangerousPaths) {
        expect(() => assertLocalSafeFilePath(badPath)).toThrow();
        expect(() => validateDocumentExtension(badPath)).toThrow();
        expect(() => validateKdocExtension(badPath)).toThrow();
      }
    });

    it('writeFileAtomic bir dizin üzerine yazmayı reddeder', async () => {
      const dir = await makeTempDir();
      await expect(writeFileAtomic(dir, Buffer.from('test'))).rejects.toMatchObject({
        code: 'INVALID_FILE_PATH',
      });
    });

    it('symlink üzerinden belge veya keyfile okunmasını reddeder (izin veriliyorsa)', async () => {
      const dir = await makeTempDir();
      const target = path.join(dir, 'real.txt');
      const linkPath = path.join(dir, 'link.txt');
      await fs.writeFile(target, 'guvenli icerik', 'utf8');

      let symlinkCreated: boolean;
      try {
        await fs.symlink(target, linkPath, 'file');
        symlinkCreated = true;
      } catch {
        // Windows geliştirici modu / admin izni kapalıysa gerçek symlink oluşturulamaz
        symlinkCreated = false;
      }

      if (symlinkCreated) {
        await expect(readValidatedDocumentFile(linkPath)).rejects.toMatchObject({
          code: 'INVALID_FILE_PATH',
        });
        await expect(readKeyfileBytes(linkPath)).rejects.toMatchObject({
          code: 'INVALID_FILE_PATH',
        });
        await expect(writeFileAtomic(linkPath, Buffer.from('x'))).rejects.toMatchObject({
          code: 'INVALID_FILE_PATH',
        });
      }
    });
  });

  describe('3. [YÜKSEK-3] Unicode BiDi spoofing ve tehlikeli çıktı uzantısı nötralizasyonu', () => {
    it('sanitizeDecryptedFileName ve sanitizeDownloadFileName zararlı ad ve uzantıları etkisizleştirir', () => {
      const maliciousNames = [
        'rapor\u202Efdp.exe',
        'fatura.pdf.exe',
        'sayfa.html',
        'ikon.svg',
        'kisa.lnk',
        'script.ps1',
        'makro.vbs',
        'kur.msi',
        'oyun.bat',
        '../../evil.cmd',
      ];

      for (const bad of maliciousNames) {
        const desktopSafe = sanitizeDecryptedFileName(bad);
        const browserSafe = sanitizeDownloadFileName(bad);

        expect(desktopSafe).not.toMatch(/[\u202a-\u202e\u2066-\u2069\u200b-\u200f\ufeff]/);
        expect(browserSafe).not.toMatch(/[\u202a-\u202e\u2066-\u2069\u200b-\u200f\ufeff]/);
        expect(desktopSafe.endsWith('.blocked.txt')).toBe(true);
        expect(browserSafe.endsWith('.blocked.txt')).toBe(true);
        expect(desktopSafe).not.toMatch(/\.(exe|html|svg|lnk|ps1|vbs|msi|bat|cmd)$/i);
        expect(browserSafe).not.toMatch(/\.(exe|html|svg|lnk|ps1|vbs|msi|bat|cmd)$/i);
      }

      // Normal belge adları dokunulmadan korunmalı
      expect(sanitizeDecryptedFileName('sozlesme_2026.pdf')).toBe('sozlesme_2026.pdf');
      expect(sanitizeDecryptedFileName('Çalışma_Raporu.docx')).toBe('Çalışma_Raporu.docx');
      expect(sanitizeDownloadFileName('notlar.txt')).toBe('notlar.txt');

      // Windows rezerve cihaz adları
      expect(sanitizeDecryptedFileName('CON.pdf')).toBe('doc_CON.pdf');
    });
  });

  describe('4. [ORTA-1] RateLimiter yol normalizasyonu ve eşzamanlılık soğuma koruması', () => {
    it('göreli ve mutlak yolları aynı sayaçta birleştirir ve cooldown uygular', async () => {
      const slept: number[] = [];
      const limiter = new RateLimiter({
        delaysMs: [0, 500, 1500, 3000],
        sleep: async (ms) => {
          slept.push(ms);
        },
      });

      const absPath = path.resolve('tmp-test-rate.kdoc');
      const relPath = path.relative(process.cwd(), absPath);

      expect(await limiter.applyFailureDelay(absPath)).toBe(500);
      expect(limiter.getFailureCount(relPath)).toBe(1);
      // Cooldown aktifken yeni paralel deneme waitBeforeAttempt ile bekletilir
      const waitedMs = await limiter.waitBeforeAttempt(relPath);
      expect(waitedMs).toBeGreaterThan(0);

      expect(await limiter.applyFailureDelay(relPath)).toBe(1500);
      expect(limiter.getFailureCount(absPath)).toBe(2);

      limiter.reset(absPath);
      expect(limiter.getFailureCount(relPath)).toBe(0);
      expect(await limiter.waitBeforeAttempt(relPath)).toBe(0);
      expect(slept[0]).toBe(500);
    });
  });

  describe('5. [ORTA-2] ApprovedPathRegistry ile keyfi dosya okuma engeli', () => {
    it('enforceApprovedPaths=true iken onaylanmamış yolları reddeder, diyalogla onaylanana izin verir', async () => {
      const dir = await makeTempDir();
      const docPath = path.join(dir, 'gizli.txt');
      await fs.writeFile(docPath, 'onayli belge icerigi', 'utf8');

      const outPath = path.join(dir, 'gizli.kdoc');
      const handlers = new Map<string, (...args: unknown[]) => unknown>();
      const listeners = new Map<string, (...args: unknown[]) => void>();
      const approvedPaths = new ApprovedPathRegistry();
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
          on: (ch, fn) => {
            listeners.set(ch, fn as (...args: unknown[]) => void);
            return undefined as never;
          },
          removeAllListeners: (ch) => {
            if (ch !== undefined) {
              listeners.delete(ch);
            } else {
              listeners.clear();
            }
            return undefined as never;
          },
        },
        dialog: {
          showOpenDialog: async () => ({
            canceled: false,
            filePaths: [docPath],
          }),
          showSaveDialog: async () => ({
            canceled: false,
            filePath: outPath,
          }),
        },
        app: { getVersion: () => '2.0.0' },
        devOrigin: null,
        allowedUiEntryUrl: uiEntryUrl,
        enforceApprovedPaths: true,
        approvedPaths,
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

      const encryptFn = handlers.get(IPC_CHANNELS.ENCRYPT_FILE)!;
      const selectFn = handlers.get(IPC_CHANNELS.SELECT_FILE)!;

      // Onaylanmamış keyfi dosya yolu kesin UNAUTHORIZED_IPC ile reddedilmeli
      await expect(
        encryptFn(trustedEvent, {
          inputPath: docPath,
          keyLength: 20,
          alphabetProfile: 'readable-safe',
          anonymousOutputName: false,
        }),
      ).rejects.toThrow(/UNAUTHORIZED_IPC/);

      // Kullanıcı diyalogla seçtiğinde onaylanıp kabul edilmeli
      await selectFn(trustedEvent, { mode: 'encrypt' });
      const encrypted = (await encryptFn(trustedEvent, {
        inputPath: docPath,
        keyLength: 20,
        alphabetProfile: 'readable-safe',
        anonymousOutputName: false,
      })) as { canceled: boolean; oneTimeKey?: string };
      expect(encrypted.canceled).toBe(false);
      expect(encrypted.oneTimeKey?.length).toBe(20);
    });
  });

  describe('6. [ORTA-4 & DÜŞÜK-1/2/3] Kapsayıcı, HTML, View-Once ve RFC 8439 sınır sertleştirmeleri', () => {
    it('v2 rezerve bayrak bitleri içeren başlık CORRUPTED_CONTAINER ile reddedilir', async () => {
      const keyBuf = stringToSensitiveBuffer(generateAccessKey().key);
      try {
        const sealed = await sealKdoc(
          Buffer.from('test-data'),
          { originalName: 't.txt', extension: '.txt', mimeType: 'text/plain' },
          keyBuf,
          {
            cipherMode: 'cascade-aes-chacha',
            kdfParams: { memoryKiB: 4096, iterations: 2, parallelism: 1 },
          },
        );
        expect(sealed.header.version).toBe(KDOC_VERSION_2);
        expect(sealed.header.cipherId).toBe(KDOC_CIPHER_CASCADE_AES_CHACHA);

        const tampered = Buffer.from(sealed.container);
        // [6..7] flags alanına tanımsız 0x0080 bitini ekle
        tampered.writeUInt16BE(0x0080, 6);
        expect(() => parseKdocHeader(tampered)).toThrow();
      } finally {
        zeroize(keyBuf);
      }
    });

    it('HTML paketleyici çift payload etiketini ve yasaklı URI/import desenlerini reddeder', async () => {
      const keyBuf = stringToSensitiveBuffer(generateAccessKey().key);
      try {
        const sealed = await sealKdoc(
          Buffer.from('hello world'),
          { originalName: 'a.txt', extension: '.txt', mimeType: 'text/plain' },
          keyBuf,
          { kdfParams: { memoryKiB: 4096, iterations: 2, parallelism: 1 } },
        );
        const html = packageToOfflineHtml(sealed.container);
        assertOfflineHtmlSecurity(html);

        // Çift #kilitdoc-payload (parser confusion) reddedilmeli
        const duplicated = html.replace(
          '</body>',
          '<script id="kilitdoc-payload" type="application/octet-stream">AAAA</script></body>',
        );
        expect(() => extractKdocFromHtml(duplicated)).toThrow();

        // javascript: URI reddedilmeli
        expect(() =>
          assertOfflineHtmlSecurity(`${html}<a href="javascript:alert(1)">x</a>`),
        ).toThrow();

        // Satır içi script kaçışları --> ve \u2028/\u2029 içermemeli
        const escaped = escapeInlineScriptContent('a</script>b<!--c-->d\u2028e\u2029f');
        expect(escaped).not.toContain('</script');
        expect(escaped).not.toContain('-->');
        expect(escaped).not.toContain('\u2028');
        expect(escaped).not.toContain('\u2029');

        // 256+ karakterli anahtar DoS girişimi tarayıcı çözücüde reddedilmeli
        await expect(
          decryptKdocInBrowser(sealed.container, 'A'.repeat(300)),
        ).rejects.toMatchObject({ code: 'INVALID_KEY' });
      } finally {
        zeroize(keyBuf);
      }
    });

    it('ViewOnceKeyManager 16 oturum üst sınırını uygular ve en eski oturumu sıfırlar', () => {
      const manager = new ViewOnceKeyManager({ sessionTtlMs: 0 });
      const firstBuf = stringToSensitiveBuffer('FIRST_SECRET_KEY_1234');
      const firstId = manager.createSession(firstBuf);

      for (let i = 0; i < VIEW_ONCE_MAX_ACTIVE_SESSIONS; i += 1) {
        manager.createSession(`SESSION_SECRET_${i.toString().padStart(6, '0')}`);
      }

      expect(manager.activeSessionCount).toBe(VIEW_ONCE_MAX_ACTIVE_SESSIONS);
      expect(manager.getSessionState(firstId)).toBe('DESTROYED');
      expect(firstBuf.every((b) => b === 0)).toBe(true);
      expect(() => manager.consumeOnce(firstId)).toThrow();
      manager.destroyAll();
    });

    it('RFC 8439 ChaCha20-Poly1305 sınır uzunluklarında (0, 1, 15, 16, 17, 63, 64, 65, 100KB) OpenSSL ile birebir eşleşir', () => {
      const key = crypto.randomBytes(32);
      const nonce = crypto.randomBytes(12);
      const aad = Buffer.alloc(KDOC_HEADER_SIZE, 0x5a);
      const sizes = [0, 1, 15, 16, 17, 63, 64, 65, 100 * 1024];

      for (const size of sizes) {
        const pt = crypto.randomBytes(size);
        const rfc = rfc8439EncryptChaCha20Poly1305(key, nonce, pt, aad);

        const openssl = crypto.createCipheriv('chacha20-poly1305', key, nonce, {
          authTagLength: 16,
        });
        openssl.setAAD(aad, { plaintextLength: pt.byteLength });
        const oCt = Buffer.concat([openssl.update(pt), openssl.final()]);
        const oTag = openssl.getAuthTag();

        expect(rfc.ciphertext.equals(oCt)).toBe(true);
        expect(rfc.authTag.equals(oTag)).toBe(true);

        const dec = rfc8439DecryptChaCha20Poly1305(key, nonce, oCt, oTag, aad);
        expect(dec.equals(pt)).toBe(true);
      }
    });
  });
});
