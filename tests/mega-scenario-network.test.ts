import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import type { IpcMainInvokeEvent } from 'electron';
import { afterEach, describe, expect, it } from 'vitest';
import {
  ALPHABET_PROFILES,
  KDOC_CIPHER_AES_256_GCM,
  KDOC_HEADER_SIZE,
  KDOC_VERSION_1,
  VIEW_ONCE_MAX_ACTIVE_SESSIONS,
  ViewOnceKeyManager,
  assertOfflineHtmlSecurity,
  computeSha256Hex,
  extractKdocFromHtml,
  generateAccessKey,
  generateKeyfileBytes,
  openKdoc,
  packageToOfflineHtml,
  readValidatedDocumentFile,
  resolveSafeOutputPath,
  sanitizeDecryptedFileName,
  sealKdoc,
  stringToSensitiveBuffer,
  writeFileAtomic,
  zeroize,
  type AlphabetProfileId,
} from '../src/core/index.js';
import { ClipboardGuard } from '../src/main/clipboardGuard.js';
import { registerIpcHandlers } from '../src/main/ipc.js';
import { RateLimiter } from '../src/main/rateLimiter.js';
import { IPC_CHANNELS } from '../src/shared/ipc-types.js';
import {
  decryptKdocInBrowser,
  sanitizeDownloadFileName,
} from '../src/ui/offline-decryptor/decryptor.js';

const FAST_KDF = {
  memoryKiB: 4096,
  iterations: 2,
  parallelism: 1,
} as const;

const tempDirs: string[] = [];

async function makeTempDir(): Promise<string> {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'kilitdoc-mega-'));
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

describe('Devasa Senaryo Ağı & Saldırı Fırtınası — KilitDoc v2.0', () => {
  describe('Ağ 1 — 7 Belge Formatı × Tüm Kriptografi Modları Tam Matris (Gerçek Disk I/O)', () => {
    it('PDF, DOCX, DOC, RTF, TXT, MD ve CSV belgelerini v1, v2 Cascade+PADME, v2+Keyfile 2FA ve .kdoc.html modlarında bayt-bayt mühürler ve çözer', async () => {
      const dir = await makeTempDir();
      const documents: ReadonlyArray<{
        name: string;
        content: Buffer;
        mime: string;
      }> = [
        {
          name: 'sozlesme.pdf',
          content: Buffer.from('%PDF-1.7\n% KilitDoc mega senaryo PDF belgesi\n' + 'P'.repeat(3460) + '\n%%EOF\n', 'utf8'),
          mime: 'application/pdf',
        },
        {
          name: 'rapor.docx',
          content: Buffer.concat([Buffer.from([0x50, 0x4b, 0x03, 0x04]), crypto.randomBytes(2048)]),
          mime: 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
        },
        {
          name: 'eski-belge.doc',
          content: Buffer.concat([
            Buffer.from([0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1]),
            crypto.randomBytes(1024),
          ]),
          mime: 'application/msword',
        },
        {
          name: 'teklif.rtf',
          content: Buffer.from('{\\rtf1\\ansi KilitDoc RTF testi \\par ğüşiöçĞÜŞİÖÇ}', 'utf8'),
          mime: 'application/rtf',
        },
        {
          name: 'kisa.txt',
          content: Buffer.from('KilitDoc kısa 🔐', 'utf8'), // 19 bayt
          mime: 'text/plain',
        },
        {
          name: 'ozet.md',
          content: Buffer.from('# Başlık\n\n- Madde 1\n- Madde 2\n', 'utf8'),
          mime: 'text/markdown',
        },
        {
          name: 'tablo.csv',
          content: Buffer.from('id,ad,not\n1,Ornek,100\n2,Deneme,95\n', 'utf8'),
          mime: 'text/csv',
        },
      ];

      const keyfile = generateKeyfileBytes(64);
      const padmeSizes = new Map<string, number>();

      try {
        for (const doc of documents) {
          const docPath = path.join(dir, doc.name);
          await fs.writeFile(docPath, doc.content);
          const validated = await readValidatedDocumentFile(docPath);
          const expectedSha = computeSha256Hex(validated.buffer);
          const key = generateAccessKey({ length: 20, profile: 'readable-safe' }).key;
          const keyBuf = stringToSensitiveBuffer(key);

          try {
            const meta = {
              originalName: validated.name,
              extension: validated.ext,
              mimeType: doc.mime,
            };

            // 1) v1 AES-256-GCM .kdoc
            const v1 = await sealKdoc(validated.buffer, meta, keyBuf, { kdfParams: FAST_KDF });
            const v1Path = path.join(dir, `${doc.name}.v1.kdoc`);
            await writeFileAtomic(v1Path, v1.container);
            const v1Read = await fs.readFile(v1Path);
            const v1Open = await openKdoc(v1Read, keyBuf);
            expect(v1Open.plaintext.equals(doc.content)).toBe(true);
            expect(v1Open.metadata.sha256).toBe(expectedSha);

            // 2) v2 Çift Kaskad + PADME .kdoc
            const v2 = await sealKdoc(validated.buffer, meta, keyBuf, {
              cipherMode: 'cascade-aes-chacha',
              enablePadding: true,
              kdfParams: FAST_KDF,
            });
            const v2Path = path.join(dir, `${doc.name}.v2.kdoc`);
            await writeFileAtomic(v2Path, v2.container);
            const v2Read = await fs.readFile(v2Path);
            padmeSizes.set(doc.name, v2Read.byteLength);
            const v2Open = await openKdoc(v2Read, keyBuf);
            expect(v2Open.plaintext.equals(doc.content)).toBe(true);
            expect(v2Open.metadata.sha256).toBe(expectedSha);

            // 3) v2 Çift Kaskad + PADME + 512-bit Keyfile 2FA .kdoc
            const v2kf = await sealKdoc(validated.buffer, meta, keyBuf, {
              cipherMode: 'cascade-aes-chacha',
              enablePadding: true,
              keyfileBytes: keyfile,
              kdfParams: FAST_KDF,
            });
            const v2kfPath = path.join(dir, `${doc.name}.2fa.kdoc`);
            await writeFileAtomic(v2kfPath, v2kf.container);
            const v2kfRead = await fs.readFile(v2kfPath);
            const v2kfOpen = await openKdoc(v2kfRead, keyBuf, { keyfileBytes: keyfile });
            expect(v2kfOpen.plaintext.equals(doc.content)).toBe(true);
            expect(v2kfOpen.metadata.sha256).toBe(expectedSha);

            // 4) Çevrimdışı .kdoc.html (hem masaüstü hem tarayıcı çözücü)
            const html = packageToOfflineHtml(v1.container, { documentLabel: doc.name });
            assertOfflineHtmlSecurity(html);
            const htmlPath = path.join(dir, `${doc.name}.kdoc.html`);
            await writeFileAtomic(htmlPath, Buffer.from(html, 'utf8'));
            const htmlDisk = await fs.readFile(htmlPath, 'utf8');
            const extracted = extractKdocFromHtml(htmlDisk);
            const deskHtml = await openKdoc(extracted, keyBuf);
            expect(deskHtml.plaintext.equals(doc.content)).toBe(true);
            const browserHtml = await decryptKdocInBrowser(extracted, key);
            expect(Buffer.from(browserHtml.plaintext).equals(doc.content)).toBe(true);
          } finally {
            zeroize(keyBuf, validated.buffer);
          }
        }

        // PADME boyut gizleme kanıtı: 19B .txt ve ~3.5KB .pdf aynı 4 KiB dolgu basamağında birebir eşit olmalı
        expect(padmeSizes.get('kisa.txt')).toBe(padmeSizes.get('sozlesme.pdf'));
      } finally {
        zeroize(keyfile);
      }
    }, 30_000);
  });

  describe('Ağ 2 — Ortadaki Adam (MITM) & Kötü Niyetli Kanal Müdahalesi Ağı', () => {
    it('key-swap, downgrade, KDF maliyet sahteciliği, HTML enjeksiyonu, silahlandırılmış dosya adları ve keyfile 2FA oracle saldırılarını reddeder', async () => {
      const dir = await makeTempDir();
      const keyA = generateAccessKey({ length: 20 }).key;
      const keyB = generateAccessKey({ length: 20 }).key;
      const bufA = stringToSensitiveBuffer(keyA);
      const bufB = stringToSensitiveBuffer(keyB);
      const keyfile = generateKeyfileBytes(64);
      const badKeyfile = Buffer.from(keyfile);
      badKeyfile[17] = (badKeyfile[17] ?? 0) ^ 0x01;

      try {
        const sealedA = await sealKdoc(
          Buffer.from('A kullanicisinin ozel belgesi'),
          { originalName: 'a.txt', extension: '.txt', mimeType: 'text/plain' },
          bufA,
          { kdfParams: FAST_KDF },
        );
        const sealedB = await sealKdoc(
          Buffer.from('B kullanicisinin ozel belgesi'),
          { originalName: 'b.txt', extension: '.txt', mimeType: 'text/plain' },
          bufB,
          {
            cipherMode: 'cascade-aes-chacha',
            enablePadding: true,
            keyfileBytes: keyfile,
            kdfParams: FAST_KDF,
          },
        );

        // 1) A <-> B çapraz anahtar değiştirme (Key-Swap)
        await expect(openKdoc(sealedA.container, bufB)).rejects.toMatchObject({
          code: 'AUTH_FAILED',
        });
        await expect(
          openKdoc(sealedB.container, bufA, { keyfileBytes: keyfile }),
        ).rejects.toMatchObject({ code: 'AUTH_FAILED' });

        // 2) Sürüm düşürme (Downgrade): v2 Cascade+Keyfile -> v1 AES-GCM
        const downgraded = Buffer.from(sealedB.container);
        downgraded.writeUInt16BE(KDOC_VERSION_1, 4);
        downgraded.writeUInt16BE(0x0000, 6);
        downgraded.writeUInt8(KDOC_CIPHER_AES_256_GCM, 9);
        await expect(
          openKdoc(downgraded, bufB, { keyfileBytes: keyfile }),
        ).rejects.toThrow();

        // 3) KDF maliyet sahteciliği (yasal aralıkta değiştirme + 4 GiB DoS)
        const kdfChanged = Buffer.from(sealedA.container);
        kdfChanged.writeUInt16BE(3, 14);
        await expect(openKdoc(kdfChanged, bufA)).rejects.toMatchObject({
          code: 'AUTH_FAILED',
        });
        const kdfDos = Buffer.from(sealedA.container);
        kdfDos.writeUInt32BE(4 * 1024 * 1024, 10);
        await expect(openKdoc(kdfDos, bufA)).rejects.toMatchObject({
          code: 'CORRUPTED_CONTAINER',
        });

        // 4) HTML kanal enjeksiyonu
        const html = packageToOfflineHtml(sealedA.container);
        expect(() =>
          extractKdocFromHtml(
            html.replace(
              '</body>',
              '<script id="kilitdoc-payload">AAAA</script></body>',
            ),
          ),
        ).toThrow();
        const forbiddenInjections = [
          'ev' + 'al("x")',
          'fet' + 'ch("https://evil.invalid")',
          'local' + 'Storage.clear()',
        ];
        for (const inj of forbiddenInjections) {
          expect(() => assertOfflineHtmlSecurity(`${html}<!-- ${inj} -->`)).toThrow();
        }

        // 5) Silahlandırılmış üst veri dosya adları
        const weapons = [
          '../../windows/system32/cmd.exe',
          'fatura\u202Efdp.ps1',
          'uygulama.\uff41\uff50\uff4b',
          'profil.mobileconfig',
          'kisayol.desktop',
          'kabuk.php',
        ];
        for (const name of weapons) {
          const dSafe = sanitizeDecryptedFileName(name);
          const bSafe = sanitizeDownloadFileName(name);
          expect(dSafe.endsWith('.blocked.txt')).toBe(true);
          expect(bSafe.endsWith('.blocked.txt')).toBe(true);
          const resolved = resolveSafeOutputPath(dir, dSafe);
          expect(path.dirname(resolved)).toBe(path.resolve(dir));
        }

        // 6) Keyfile 2FA oracle kontrolleri
        await expect(openKdoc(sealedB.container, bufB)).rejects.toMatchObject({
          code: 'KEYFILE_REQUIRED',
        });
        await expect(
          openKdoc(sealedB.container, bufB, { keyfileBytes: badKeyfile }),
        ).rejects.toMatchObject({ code: 'AUTH_FAILED' });
        await expect(
          openKdoc(sealedB.container, bufA, { keyfileBytes: keyfile }),
        ).rejects.toMatchObject({ code: 'AUTH_FAILED' });
      } finally {
        zeroize(bufA, bufB, keyfile, badKeyfile);
      }
    });
  });

  describe('Ağ 3 — 250+ Mutasyon Fırtınası, 20-Paralel KDF Fırtınası, View-Once Kuşatması & 2.000 Anahtar', () => {
    it('250+ deterministik ikili saldırı mutasyonunu %100 reddeder (0 çökme, 0 yanlış kabul)', async () => {
      const key = generateAccessKey({ length: 20 }).key;
      const keyBuf = stringToSensitiveBuffer(key);
      const keyfile = generateKeyfileBytes(64);
      const payload = Buffer.from('250+ mutasyon fırtınası hedef belgesi');
      const meta = {
        originalName: 'storm.txt',
        extension: '.txt',
        mimeType: 'text/plain',
      };

      try {
        const v1 = await sealKdoc(payload, meta, keyBuf, { kdfParams: FAST_KDF });
        const v2 = await sealKdoc(payload, meta, keyBuf, {
          cipherMode: 'cascade-aes-chacha',
          enablePadding: true,
          keyfileBytes: keyfile,
          kdfParams: FAST_KDF,
        });

        const mutations: Array<{ buf: Buffer; isV2: boolean }> = [];

        // 1) 70 kesme sınırı (0..69)
        for (let len = 0; len < 70; len += 1) {
          mutations.push({
            buf: Buffer.from(v1.container.subarray(0, len)),
            isV2: false,
          });
        }

        // 2) 54 başlık baytının her birinde tek-bit çevirme (v1)
        for (let offset = 0; offset < KDOC_HEADER_SIZE; offset += 1) {
          const m = Buffer.from(v1.container);
          m[offset] = (m[offset] ?? 0) ^ 0x01;
          mutations.push({ buf: m, isV2: false });
        }

        // 3) Şifreli yük + Auth Tag boyunca 60 farklı ofsette bit çevirme (30 v1 + 30 v2)
        for (let i = 0; i < 30; i += 1) {
          const m1 = Buffer.from(v1.container);
          const pos1 = KDOC_HEADER_SIZE + ((i * 7) % (m1.byteLength - KDOC_HEADER_SIZE));
          m1[pos1] = (m1[pos1] ?? 0) ^ (1 << (i % 8));
          mutations.push({ buf: m1, isV2: false });

          const m2 = Buffer.from(v2.container);
          const pos2 = KDOC_HEADER_SIZE + ((i * 137) % (m2.byteLength - KDOC_HEADER_SIZE));
          m2[pos2] = (m2[pos2] ?? 0) ^ (1 << (i % 8));
          mutations.push({ buf: m2, isV2: true });
        }

        // 4) 70 yapısal ve rastgele mutasyon
        // Sona eklenen çöp baytlar (10)
        for (let i = 1; i <= 10; i += 1) {
          mutations.push({
            buf: Buffer.concat([v1.container, crypto.randomBytes(i)]),
            isV2: false,
          });
        }
        // Sıfırlanmış salt / nonce / tag (3)
        const zeroSalt = Buffer.from(v1.container);
        zeroSalt.fill(0, 18, 34);
        mutations.push({ buf: zeroSalt, isV2: false });
        const zeroNonce = Buffer.from(v1.container);
        zeroNonce.fill(0, 34, 46);
        mutations.push({ buf: zeroNonce, isV2: false });
        const zeroTag = Buffer.from(v1.container);
        zeroTag.fill(0, zeroTag.byteLength - 16);
        mutations.push({ buf: zeroTag, isV2: false });
        // Sahte dev KDF başlıkları (3)
        const hugeMem = Buffer.from(v1.container);
        hugeMem.writeUInt32BE(0xffffffff, 10);
        mutations.push({ buf: hugeMem, isV2: false });
        const hugeIter = Buffer.from(v1.container);
        hugeIter.writeUInt16BE(0xffff, 14);
        mutations.push({ buf: hugeIter, isV2: false });
        const hugePar = Buffer.from(v1.container);
        hugePar.writeUInt16BE(0xffff, 16);
        mutations.push({ buf: hugePar, isV2: false });
        // Rastgele ikili çöp (54)
        for (let i = 0; i < 54; i += 1) {
          mutations.push({
            buf: crypto.randomBytes(8 + i * 5),
            isV2: false,
          });
        }

        expect(mutations.length).toBeGreaterThanOrEqual(250);

        let rejectedCount = 0;
        for (const item of mutations) {
          try {
            await openKdoc(
              item.buf,
              keyBuf,
              item.isV2 ? { keyfileBytes: keyfile } : {},
            );
          } catch {
            rejectedCount += 1;
          }
        }
        expect(rejectedCount).toBe(mutations.length);
      } finally {
        zeroize(keyBuf, keyfile);
      }
    }, 30_000);

    it('20-paralel IPC brute-force/OOM sel fırtınasında sistemi korur ve sonrasında her iki belgeyi doğru anahtarıyla çözer', async () => {
      const dir = await makeTempDir();
      const key1 = generateAccessKey({ length: 20 }).key;
      const key2 = generateAccessKey({ length: 20 }).key;
      const buf1 = stringToSensitiveBuffer(key1);
      const buf2 = stringToSensitiveBuffer(key2);
      const path1 = path.join(dir, 'doc1.kdoc');
      const path2 = path.join(dir, 'doc2.kdoc');
      const out1 = path.join(dir, 'doc1-ok.txt');
      const out2 = path.join(dir, 'doc2-ok.txt');

      const s1 = await sealKdoc(
        Buffer.from('Belge 1 fırtına sonrası'),
        { originalName: 'doc1.txt', extension: '.txt', mimeType: 'text/plain' },
        buf1,
        { kdfParams: FAST_KDF },
      );
      const s2 = await sealKdoc(
        Buffer.from('Belge 2 fırtına sonrası'),
        { originalName: 'doc2.txt', extension: '.txt', mimeType: 'text/plain' },
        buf2,
        { kdfParams: FAST_KDF },
      );
      await fs.writeFile(path1, s1.container);
      await fs.writeFile(path2, s2.container);
      zeroize(buf1, buf2);

      const rateLimiter = new RateLimiter({
        delaysMs: [0, 10, 20, 40, 50],
        maxConcurrent: 2,
        maxQueueSize: 6,
      });

      let nextOut = out1;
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
          showSaveDialog: async () => ({ canceled: false, filePath: nextOut }),
        },
        app: { getVersion: () => '0.2.0' },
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
      const ev = {
        senderFrame: { url: uiEntryUrl },
        sender: { isDestroyed: () => false, send: () => undefined },
      } as unknown as IpcMainInvokeEvent;

      // 20 paralel yanlış-anahtarlı saldırı isteği
      const stormResults = await Promise.allSettled(
        Array.from({ length: 20 }, (_, idx) =>
          decryptFn(ev, {
            inputPath: idx % 2 === 0 ? path1 : path2,
            accessKey: `StormWrongKey_${idx.toString().padStart(6, '0')}`,
          }),
        ),
      );
      expect(stormResults.every((r) => r.status === 'rejected')).toBe(true);

      // Fırtına sonrasında her iki dosya da doğru anahtarıyla eksiksiz açılmalı
      nextOut = out1;
      const ok1 = (await decryptFn(ev, { inputPath: path1, accessKey: key1 })) as {
        canceled: boolean;
      };
      expect(ok1.canceled).toBe(false);
      expect(await fs.readFile(out1, 'utf8')).toBe('Belge 1 fırtına sonrası');

      nextOut = out2;
      const ok2 = (await decryptFn(ev, { inputPath: path2, accessKey: key2 })) as {
        canceled: boolean;
      };
      expect(ok2.canceled).toBe(false);
      expect(await fs.readFile(out2, 'utf8')).toBe('Belge 2 fırtına sonrası');
    }, 30_000);

    it('View-Once kasa kuşatması (50 oturum) ve 2.000 CSPRNG anahtar çakışmasızlık stresini geçer', () => {
      const manager = new ViewOnceKeyManager({ sessionTtlMs: 0 });
      const trackedBuffers: Buffer[] = [];
      const sessionIds: string[] = [];

      for (let i = 0; i < 50; i += 1) {
        const keyBuf = stringToSensitiveBuffer(`VaultKey_${i.toString().padStart(12, '0')}`);
        trackedBuffers.push(keyBuf);
        const sid = manager.createSession(keyBuf);
        sessionIds.push(sid);
        expect(manager.activeSessionCount).toBeLessThanOrEqual(
          VIEW_ONCE_MAX_ACTIVE_SESSIONS,
        );
      }

      // İlk 34 oturum otomatik tahliye edilip 0x00 sıfırlanmış olmalı
      for (let i = 0; i < 50 - VIEW_ONCE_MAX_ACTIVE_SESSIONS; i += 1) {
        expect(trackedBuffers[i]!.every((b) => b === 0)).toBe(true);
        expect(() => manager.consumeOnce(sessionIds[i]!)).toThrow(
          expect.objectContaining({ code: 'KEY_ALREADY_CONSUMED' }),
        );
      }

      // Kalan 16 oturum tam 1 kez okunur, 2. kez reddedilir
      for (let i = 50 - VIEW_ONCE_MAX_ACTIVE_SESSIONS; i < 50; i += 1) {
        expect(manager.consumeOnce(sessionIds[i]!)).toContain('VaultKey_');
        expect(() => manager.consumeOnce(sessionIds[i]!)).toThrow(
          expect.objectContaining({ code: 'KEY_ALREADY_CONSUMED' }),
        );
      }

      // 20 sahte 32-hex oturum kimliği
      for (let i = 0; i < 20; i += 1) {
        const fakeId = crypto.randomBytes(16).toString('hex');
        expect(() => manager.consumeOnce(fakeId)).toThrow(
          expect.objectContaining({ code: 'KEY_SESSION_NOT_FOUND' }),
        );
      }

      manager.destroyAll();
      expect(trackedBuffers.every((buf) => buf.every((b) => b === 0))).toBe(true);

      // 2.000 CSPRNG anahtar stresi (4 profil × 4 uzunluk × 125)
      const profiles = Object.keys(ALPHABET_PROFILES) as AlphabetProfileId[];
      const lengths = [16, 20, 24, 32] as const;
      const seen = new Set<string>();
      for (const profile of profiles) {
        for (const length of lengths) {
          for (let i = 0; i < 125; i += 1) {
            const generated = generateAccessKey({ length, profile });
            expect(generated.key.length).toBe(length);
            expect(generated.entropyBits).toBeGreaterThanOrEqual(95);
            expect(seen.has(generated.key)).toBe(false);
            seen.add(generated.key);
          }
        }
      }
      expect(seen.size).toBe(2000);
    });
  });
});
