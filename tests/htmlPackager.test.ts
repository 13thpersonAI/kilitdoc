import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import vm from 'node:vm';
import type { IpcMainInvokeEvent } from 'electron';
import { afterEach, describe, expect, it } from 'vitest';
import {
  CANONICAL_OFFLINE_CSP,
  extractKdocFromHtml,
  generateAccessKey,
  isKilitDocError,
  openKdoc,
  packageToOfflineHtml,
  sealKdoc,
  stringToSensitiveBuffer,
  ViewOnceKeyManager,
} from '../src/core/index';
import { ClipboardGuard } from '../src/main/clipboardGuard';
import {
  registerIpcHandlers,
  validateEncryptFileRequest,
} from '../src/main/ipc';
import {
  IPC_CHANNELS,
  type DecryptFileResult,
  type EncryptFileResult,
} from '../src/shared/ipc-types';
import {
  decodeBase64Chunked,
  decryptKdocInBrowser,
  OfflineDecryptError,
  parseKdocHeaderBrowser,
  sanitizeDownloadFileName,
  sanitizeKeyInput,
} from '../src/ui/offline-decryptor/decryptor';

const CANONICAL_CSP_META = `<meta http-equiv="Content-Security-Policy" content="${CANONICAL_OFFLINE_CSP}">`;

const FAST_TEST_KDF = {
  memoryKiB: 1024,
  iterations: 1,
  parallelism: 1,
} as const;

describe('Faz 5 — Çevrimdışı .kdoc.html Paketleyici & Tarayıcı Çözücü Çapraz Uyumluluk Testleri', () => {
  let tempDir: string | null = null;

  afterEach(async () => {
    if (tempDir !== null) {
      await fs.rm(tempDir, { recursive: true, force: true });
      tempDir = null;
    }
  });

  it('sealKdoc -> packageToOfflineHtml zorunlu CSP etiketini ve sıfır harici URL garantisini sağlar, extractKdocFromHtml bayt-bayt geri kazanır', async () => {
    const originalBytes = Buffer.from(
      '%PDF-1.7\n% KilitDoc Faz 5 sentetik belge içeriği — Türkçe karakterler: ğüşiöçĞÜŞİÖÇ\n%%EOF\n',
      'utf8',
    );
    const { key } = generateAccessKey({ length: 20, profile: 'readable-safe' });
    const keyBuf = stringToSensitiveBuffer(key);

    const sealed = await sealKdoc(
      originalBytes,
      {
        originalName: 'gizli-sozlesme-2026.pdf',
        extension: '.pdf',
        mimeType: 'application/pdf',
      },
      keyBuf,
      { kdf: FAST_TEST_KDF },
    );

    const html = packageToOfflineHtml(sealed.container, {
      documentLabel: 'gizli-sozlesme-2026.pdf',
    });

    // 1. Kanonik CSP meta etiketi birebir bulunmalı
    expect(html).toContain(CANONICAL_CSP_META);

    // 2. Sıfır harici URL veya ağ API çağrısı
    expect(html).not.toMatch(/http:\/\//i);
    expect(html).not.toMatch(/https:\/\//i);
    expect(html).not.toMatch(/\bfetch\s*\(/i);
    expect(html).not.toMatch(/\bXMLHttpRequest\b/i);
    expect(html).not.toMatch(/\bWebSocket\b/i);
    expect(html).not.toMatch(/\bEventSource\b/i);
    expect(html).not.toMatch(/\bsendBeacon\b/i);

    // 3. Zorunlu Türkçe çevrimdışı arayüz öğeleri ve karanlık/açık tema
    expect(html).toContain('%100 Çevrimdışı Çözücü — İnternet Gerektirmez');
    expect(html).toContain('Belgeyi Çöz ve İndir');
    expect(html).toContain('minlength="16"');
    expect(html).toContain('prefers-color-scheme: dark');

    // 4. Gömülü .kdoc yükü bayt-bayt geri çıkarılabilmeli
    const extracted = extractKdocFromHtml(html);
    expect(Buffer.from(extracted).equals(sealed.container)).toBe(true);

    // 5. Masaüstü openKdoc da çıkarılan veriyi eksiksiz çözebilmeli
    const openedDesktop = await openKdoc(extracted, keyBuf);
    expect(openedDesktop.plaintext.equals(originalBytes)).toBe(true);
    expect(openedDesktop.metadata.originalName).toBe('gizli-sozlesme-2026.pdf');
  });

  it('Node.js v24.17.0 (varsayılan 64 MiB t=3 p=1 Argon2id + AES-256-GCM) çıktısı @noble/hashes 2.5.0 + SubtleCrypto ile bayt-bayt çözülür', async () => {
    const binaryPayload = crypto.randomBytes(4096);
    const { key } = generateAccessKey({ length: 20, profile: 'readable-safe' });
    const keyBuf = stringToSensitiveBuffer(key);

    // Varsayılan tam üretim Argon2id parametreleri (m=65536 KiB, t=3, p=1) ile mühürle
    const sealed = await sealKdoc(
      binaryPayload,
      {
        originalName: 'mali_rapor_2026.pdf',
        extension: '.pdf',
        mimeType: 'application/pdf',
      },
      keyBuf,
    );

    const html = packageToOfflineHtml(sealed.container, {
      documentLabel: 'mali_rapor_2026.pdf',
    });
    const extracted = extractKdocFromHtml(html);

    const progressValues: number[] = [];
    const decrypted = await decryptKdocInBrowser(extracted, key, {
      onProgress: (p) => {
        progressValues.push(p);
      },
    });

    expect(Buffer.from(decrypted.plaintext).equals(binaryPayload)).toBe(true);
    expect(decrypted.metadata.originalName).toBe('mali_rapor_2026.pdf');
    expect(decrypted.metadata.extension).toBe('.pdf');
    expect(decrypted.metadata.mimeType).toBe('application/pdf');
    expect(decrypted.metadata.size).toBe(binaryPayload.byteLength);
    expect(decrypted.metadata.sha256).toBe(sealed.metadata.sha256);
    expect(decrypted.safeFileName).toBe('mali_rapor_2026.pdf');
    expect(progressValues.length).toBeGreaterThan(0);
  }, 30_000);

  it('tarayıcı çözücüsü 1 karakter yanlış anahtar ve 1-bit bozulmuş başlık/şifreli-metin/tag yüklerini kesin reddeder', async () => {
    const plaintext = Buffer.from(
      'Bütünlük ve kimlik doğrulama testi — 1 bit değişirse reddedilmeli.',
      'utf8',
    );
    const key = 'K7mP!x9Qr2#vN4wZ8tB@';
    const keyBuf = stringToSensitiveBuffer(key);

    const sealed = await sealKdoc(
      plaintext,
      {
        originalName: 'butunluk.txt',
        extension: '.txt',
        mimeType: 'text/plain',
      },
      keyBuf,
      { kdf: FAST_TEST_KDF },
    );

    const html = packageToOfflineHtml(sealed.container);
    const extracted = extractKdocFromHtml(html);

    // 1. 1 karakter yanlış anahtar
    const wrongKey = `${key.slice(0, -1)}?`;
    await expect(
      decryptKdocInBrowser(extracted, wrongKey),
    ).rejects.toSatisfy(
      (err: unknown) =>
        err instanceof OfflineDecryptError && err.code === 'AUTH_FAILED',
    );

    // 2. Başlıkta (54B AAD içinde flags alanında) 1-bit bozulma
    const tamperedHeader = Uint8Array.from(extracted);
    tamperedHeader[7] = (tamperedHeader[7] ?? 0) ^ 0x01;
    await expect(
      decryptKdocInBrowser(tamperedHeader, key),
    ).rejects.toSatisfy(
      (err: unknown) =>
        err instanceof OfflineDecryptError && err.code === 'AUTH_FAILED',
    );

    // 3. Şifreli metinde 1-bit bozulma
    const tamperedCiphertext = Uint8Array.from(extracted);
    tamperedCiphertext[60] = (tamperedCiphertext[60] ?? 0) ^ 0x80;
    await expect(
      decryptKdocInBrowser(tamperedCiphertext, key),
    ).rejects.toSatisfy(
      (err: unknown) =>
        err instanceof OfflineDecryptError && err.code === 'AUTH_FAILED',
    );

    // 4. Son 16 baytlık GCM Auth Tag içinde 1-bit bozulma
    const tamperedTag = Uint8Array.from(extracted);
    const lastIdx = tamperedTag.byteLength - 1;
    tamperedTag[lastIdx] = (tamperedTag[lastIdx] ?? 0) ^ 0x01;
    await expect(
      decryptKdocInBrowser(tamperedTag, key),
    ).rejects.toSatisfy(
      (err: unknown) =>
        err instanceof OfflineDecryptError && err.code === 'AUTH_FAILED',
    );
  });

  it('documentLabel içindeki </script><script>alert(1)</script> XSS enjeksiyon girişimini tamamen etkisizleştirir', async () => {
    const plaintext = Buffer.from('XSS savunma testi içeriği', 'utf8');
    const key = 'Ab3!Xk9@Lm2#Pq7$Zr8%';
    const sealed = await sealKdoc(
      plaintext,
      {
        originalName: 'test.txt',
        extension: '.txt',
        mimeType: 'text/plain',
      },
      stringToSensitiveBuffer(key),
      { kdf: FAST_TEST_KDF },
    );

    const maliciousLabel =
      '</script><script>alert(1)</script><img src=x onerror="alert(2)">';
    const html = packageToOfflineHtml(sealed.container, {
      documentLabel: maliciousLabel,
    });

    // Ham XSS payload HTML içinde asla yer almamalı
    expect(html).not.toContain('</script><script>alert(1)</script>');
    expect(html).not.toContain('<script>alert(1)</script>');
    expect(html).not.toContain('<img src=x');

    // Kaçırılmış güvenli metin varlıkları görünmeli
    expect(html).toContain('&lt;/script&gt;&lt;script&gt;alert(1)&lt;/script&gt;');

    // HTML içinde yalnızca 2 adet <script etiketi olmalı (payload + gömülü çözücü)
    const scriptTagMatches = html.match(/<script\b/gi) ?? [];
    expect(scriptTagMatches).toHaveLength(2);

    // Gömülü yük yine eksiksiz çıkarılıp çözülebilmeli
    const extracted = extractKdocFromHtml(html);
    const decrypted = await decryptKdocInBrowser(extracted, key);
    expect(Buffer.from(decrypted.plaintext).equals(plaintext)).toBe(true);
  });

  it('DoS üst sınırlarını aşan Argon2id başlığını KDF çalışmadan reddeder ve tarayıcı yardımcıları güvenli çalışır', async () => {
    const plaintext = Buffer.from('DoS test verisi', 'utf8');
    const sealed = await sealKdoc(
      plaintext,
      {
        originalName: 'dos.txt',
        extension: '.txt',
        mimeType: 'text/plain',
      },
      stringToSensitiveBuffer('Ab3!Xk9@Lm2#Pq7$Zr8%'),
      { kdf: FAST_TEST_KDF },
    );

    const dosContainer = Uint8Array.from(sealed.container);
    const view = new DataView(
      dosContainer.buffer,
      dosContainer.byteOffset,
      dosContainer.byteLength,
    );
    // Bellek parametresini 512 MiB (524288 KiB > 262144 KiB üst sınırı) olarak sahtele
    view.setUint32(10, 524288, false);

    expect(() => parseKdocHeaderBrowser(dosContainer)).toThrow(
      OfflineDecryptError,
    );

    // Parçalı Base64 çözücü büyük yük (> 128 KB) testi
    const largeBytes = crypto.randomBytes(140_000);
    const base64WithNewlines = largeBytes
      .toString('base64')
      .replace(/(.{76})/g, '$1\n');
    const decoded = decodeBase64Chunked(base64WithNewlines);
    expect(Buffer.from(decoded).equals(largeBytes)).toBe(true);

    // Dosya adı temizleme ve anahtar temizleme kontrolleri
    expect(sanitizeDownloadFileName('../../etc/passwd')).toBe('passwd');
    expect(sanitizeDownloadFileName('CON.pdf')).toBe('doc_CON.pdf');
    expect(sanitizeDownloadFileName('a<b>c:d.txt')).toBe('a_b_c_d.txt');
    expect(sanitizeKeyInput('Ab3! - Xk9@ - Lm2# - Pq7$ - Zr8%', true)).toBe(
      'Ab3!Xk9@Lm2#Pq7$Zr8%',
    );
    expect(sanitizeKeyInput('Ab-3!Xk9@Lm2#Pq7$Zr8', true)).toBe(
      'Ab-3!Xk9@Lm2#Pq7$Zr8',
    );
  });

  it('IPC katmanı outputFormat: "kdoc-html" ile atomik .kdoc.html üretir ve hem tarayıcı çözücüsü hem masaüstü IPC ile çözülür', async () => {
    // Geçersiz outputFormat doğrulaması
    try {
      validateEncryptFileRequest({
        inputPath: 'C:\\belgeler\\rapor.txt',
        keyLength: 20,
        alphabetProfile: 'readable-safe',
        anonymousOutputName: false,
        outputFormat: 'zip',
      });
      expect.fail('Geçersiz outputFormat reddedilmeliydi.');
    } catch (error: unknown) {
      expect(isKilitDocError(error)).toBe(true);
      if (isKilitDocError(error)) {
        expect(error.code).toBe('INVALID_IPC_PAYLOAD');
      }
    }

    tempDir = await fs.mkdtemp(path.join(os.tmpdir(), 'kilitdoc-faz5-ipc-'));
    const sourceTxtPath = path.join(tempDir, 'sunum-notlari.txt');
    const outputHtmlPath = path.join(tempDir, 'sunum-notlari.kdoc.html');
    const restoredTxtPath = path.join(tempDir, 'geri-yuklenen-notlar.txt');
    const originalContent =
      'KilitDoc Faz 5 çevrimdışı .kdoc.html uçtan uca doğrulama içeriği.';
    await fs.writeFile(sourceTxtPath, originalContent, 'utf8');

    const handlers = new Map<
      string,
      (event: IpcMainInvokeEvent, ...args: unknown[]) => unknown
    >();
    const mockIpcMain = {
      handle: (
        channel: string,
        listener: (event: IpcMainInvokeEvent, ...args: unknown[]) => unknown,
      ) => {
        handlers.set(channel, listener);
      },
      removeHandler: (channel: string) => {
        handlers.delete(channel);
      },
    };

    let saveCall = 0;
    const mockDialog = {
      showOpenDialog: async () => ({
        canceled: false,
        filePaths: [outputHtmlPath],
      }),
      showSaveDialog: async () => {
        saveCall += 1;
        return {
          canceled: false,
          filePath: saveCall === 1 ? outputHtmlPath : restoredTxtPath,
        };
      },
    };

    const viewOnceManager = new ViewOnceKeyManager({ sessionTtlMs: 0 });
    let clipboardText = '';
    const clipboardGuard = new ClipboardGuard({
      readText: () => clipboardText,
      writeText: (value: string) => {
        clipboardText = value;
      },
      clear: () => {
        clipboardText = '';
      },
    });

    registerIpcHandlers({
      ipcMain: mockIpcMain,
      dialog: mockDialog as never,
      app: { getVersion: () => '0.2.0' },
      devOrigin: null,
      viewOnceManager,
      clipboardGuard,
    });

    const trustedEvent = {
      senderFrame: { url: 'file:///C:/app/dist/ui/index.html' },
      sender: {
        isDestroyed: () => false,
        send: () => undefined,
      },
    } as unknown as IpcMainInvokeEvent;

    const encryptHandler = handlers.get(IPC_CHANNELS.ENCRYPT_FILE);
    const decryptHandler = handlers.get(IPC_CHANNELS.DECRYPT_FILE);
    expect(encryptHandler).toBeDefined();
    expect(decryptHandler).toBeDefined();

    // 1. A Kişisi .kdoc.html formatında şifreler
    const encryptRes = (await encryptHandler!(trustedEvent, {
      inputPath: sourceTxtPath,
      keyLength: 20,
      alphabetProfile: 'readable-safe',
      anonymousOutputName: false,
      outputFormat: 'kdoc-html',
      operationId: 'op-faz5-enc',
    })) as EncryptFileResult;

    expect(encryptRes.canceled).toBe(false);
    if (encryptRes.canceled) {
      throw new Error('Beklenmeyen iptal');
    }
    expect(encryptRes.outputFormat).toBe('kdoc-html');
    expect(encryptRes.outputFileName).toBe('sunum-notlari.kdoc.html');

    const writtenHtml = await fs.readFile(outputHtmlPath, 'utf8');
    expect(writtenHtml).toContain(CANONICAL_CSP_META);
    expect(writtenHtml).not.toMatch(/https?:\/\//i);

    // 2. B Kişisi tarayıcı çözücüsüyle çevrimdışı çözer
    const extracted = extractKdocFromHtml(writtenHtml);
    const browserResult = await decryptKdocInBrowser(
      extracted,
      encryptRes.oneTimeKey,
    );
    expect(Buffer.from(browserResult.plaintext).toString('utf8')).toBe(
      originalContent,
    );

    // 3. B Kişisi isterse aynı .kdoc.html dosyasını masaüstü KilitDoc IPC ile de çözebilir
    const decryptRes = (await decryptHandler!(trustedEvent, {
      inputPath: outputHtmlPath,
      accessKey: encryptRes.oneTimeKey,
      operationId: 'op-faz5-dec',
    })) as DecryptFileResult;

    expect(decryptRes.canceled).toBe(false);
    if (decryptRes.canceled) {
      throw new Error('Beklenmeyen iptal');
    }
    const restoredText = await fs.readFile(restoredTxtPath, 'utf8');
    expect(restoredText).toBe(originalContent);
  }, 30_000);

  it('üretilen .kdoc.html içindeki gömülü inline IIFE betiği sıfır ağ erişimiyle çalışır, belgeyi çözer ve Blob URL indirip iptal eder', async () => {
    const originalBytes = Buffer.from(
      'Inline IIFE tarayıcı simülasyonu doğrulama metni — KilitDoc Faz 5',
      'utf8',
    );
    const key = 'K7mP!x9Qr2#vN4wZ8tB@';
    const sealed = await sealKdoc(
      originalBytes,
      {
        originalName: 'cevrimdisi-belge.txt',
        extension: '.txt',
        mimeType: 'text/plain',
      },
      stringToSensitiveBuffer(key),
      { kdf: FAST_TEST_KDF },
    );

    const html = packageToOfflineHtml(sealed.container, {
      documentLabel: 'cevrimdisi-belge.txt',
    });

    // HTML'deki 2. <script> etiketi olan gömülü çözücü IIFE betiğini çıkar
    const scriptRegex = /<script\b[^>]*>([\s\S]*?)<\/script>/gi;
    const scripts: string[] = [];
    let match: RegExpExecArray | null = scriptRegex.exec(html);
    while (match !== null) {
      scripts.push(match[1] ?? '');
      match = scriptRegex.exec(html);
    }
    expect(scripts).toHaveLength(2);
    const payloadBase64 = scripts[0] ?? '';
    const inlineIifeScript = scripts[1] ?? '';
    expect(inlineIifeScript.length).toBeGreaterThan(1000);

    // Minimal tarayıcı DOM ortamı (sıfır ağ API'si: fetch/XMLHttpRequest tanımsız)
    type Listener = (event: unknown) => void;
    const createMockElement = (initial: Record<string, unknown> = {}) => {
      const listeners = new Map<string, Listener[]>();
      return {
        hidden: false,
        disabled: false,
        checked: true,
        value: '',
        type: 'password',
        textContent: '',
        dataset: {} as Record<string, string>,
        style: {} as Record<string, string>,
        attributes: {} as Record<string, string>,
        setAttribute(name: string, val: string) {
          this.attributes[name] = val;
        },
        addEventListener(name: string, fn: Listener) {
          const list = listeners.get(name) ?? [];
          list.push(fn);
          listeners.set(name, list);
        },
        dispatch(name: string, event: unknown) {
          for (const fn of listeners.get(name) ?? []) {
            fn(event);
          }
        },
        focus() {
          // no-op
        },
        ...initial,
      };
    };

    const elements: Record<string, ReturnType<typeof createMockElement>> = {
      'kilitdoc-payload': createMockElement({ textContent: payloadBase64 }),
      'kilitdoc-form': createMockElement(),
      'kilitdoc-key': createMockElement({ value: key }),
      'kilitdoc-toggle-key': createMockElement(),
      'kilitdoc-eye-open': createMockElement(),
      'kilitdoc-eye-closed': createMockElement({ hidden: true }),
      'kilitdoc-auto-clean': createMockElement({ checked: true }),
      'kilitdoc-char-badge': createMockElement(),
      'kilitdoc-submit': createMockElement(),
      'kilitdoc-loading': createMockElement({ hidden: true }),
      'kilitdoc-progress-bar': createMockElement(),
      'kilitdoc-progress-label': createMockElement(),
      'kilitdoc-error': createMockElement({ hidden: true }),
      'kilitdoc-error-msg': createMockElement(),
      'kilitdoc-success': createMockElement({ hidden: true }),
      'kilitdoc-success-name': createMockElement(),
      'kilitdoc-success-meta': createMockElement(),
      'kilitdoc-success-sha': createMockElement(),
    };

    let downloadedBlob: Blob | null = null;
    let downloadedName = '';
    let clickTriggered = false;
    let revokedUrl = '';
    let networkAttempted = false;

    const scheduledCallbacks: Array<() => void> = [];
    const mockDocument = {
      readyState: 'complete',
      getElementById: (id: string) => elements[id] ?? null,
      createElement: () => ({
        href: '',
        download: '',
        rel: '',
        style: {} as Record<string, string>,
        click() {
          clickTriggered = true;
          downloadedName = this.download;
        },
        remove() {
          // no-op
        },
      }),
      body: {
        appendChild: () => undefined,
      },
      addEventListener: () => undefined,
    };

    const mockUrl = {
      createObjectURL: (blob: Blob) => {
        downloadedBlob = blob;
        return 'blob:kilitdoc-offline-test';
      },
      revokeObjectURL: (url: string) => {
        revokedUrl = url;
      },
    };

    const sandbox: Record<string, unknown> = {
      document: mockDocument,
      window: {
        setTimeout: (fn: () => void) => {
          scheduledCallbacks.push(fn);
          return 1;
        },
      },
      setTimeout,
      clearTimeout,
      crypto: globalThis.crypto,
      TextEncoder,
      TextDecoder,
      Blob,
      URL: mockUrl,
      Uint8Array,
      Uint32Array,
      Int8Array,
      DataView,
      ArrayBuffer,
      BigInt,
      Math,
      JSON,
      Error,
      TypeError,
      RangeError,
      Promise,
      Object,
      Array,
      Number,
      String,
      RegExp,
      // Ağ çağrısı yapılırsa anında yakala
      XMLHttpRequest: function blockedXhr() {
        networkAttempted = true;
        throw new Error('Blocked');
      },
    };
    sandbox['globalThis'] = sandbox;

    vm.runInNewContext(inlineIifeScript, sandbox);

    // Form submit olayını tetikle ve asenkron çözmenin tamamlanmasını bekle
    elements['kilitdoc-form']!.dispatch('submit', {
      preventDefault: () => undefined,
    });

    await new Promise<void>((resolve, reject) => {
      const startedAt = Date.now();
      const poll = (): void => {
        if (clickTriggered) {
          resolve();
          return;
        }
        if (Date.now() - startedAt > 10_000) {
          reject(new Error('Inline çözücü zaman aşımına uğradı.'));
          return;
        }
        setTimeout(poll, 15);
      };
      poll();
    });

    for (const cb of scheduledCallbacks) {
      cb();
    }

    expect(networkAttempted).toBe(false);
    expect(clickTriggered).toBe(true);
    expect(downloadedName).toBe('cevrimdisi-belge.txt');
    expect(revokedUrl).toBe('blob:kilitdoc-offline-test');
    expect(downloadedBlob).not.toBeNull();
    const downloadedBytes = Buffer.from(await downloadedBlob!.arrayBuffer());
    expect(downloadedBytes.equals(originalBytes)).toBe(true);
    expect(elements['kilitdoc-key']!.value).toBe('');
    expect(elements['kilitdoc-success']!.hidden).toBe(false);
    expect(elements['kilitdoc-success-name']!.textContent).toBe(
      'cevrimdisi-belge.txt',
    );
  }, 20_000);
});
