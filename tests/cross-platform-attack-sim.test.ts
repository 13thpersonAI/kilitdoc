import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import vm from 'node:vm';
import type { IpcMainEvent } from 'electron';
import { describe, expect, it, vi } from 'vitest';
import {
  KDOC_HEADER_SIZE,
  ViewOnceKeyManager,
  assertLocalSafeFilePath,
  assertOfflineHtmlSecurity,
  generateAccessKey,
  openKdoc,
  packageToOfflineHtml,
  sanitizeDecryptedFileName,
  sealKdoc,
  stringToSensitiveBuffer,
  zeroize,
} from '../src/core/index.js';
import { ClipboardGuard } from '../src/main/clipboardGuard.js';
import {
  ApprovedPathRegistry,
  registerIpcHandlers,
  validateDecryptFileRequest,
  validateEncryptFileRequest,
} from '../src/main/ipc.js';
import { RateLimiter } from '../src/main/rateLimiter.js';
import {
  PRODUCTION_CSP,
  PRODUCTION_DNS_LOCK_SWITCH,
  detectDangerousRuntimeFlags,
} from '../src/main/security.js';
import { IPC_CHANNELS } from '../src/shared/ipc-types.js';
import { generateQrMatrix } from '../src/shared/qrMatrix.js';
import {
  decryptKdocInBrowser,
  sanitizeDownloadFileName,
} from '../src/ui/offline-decryptor/decryptor.js';

const FAST_KDF = {
  memoryKiB: 4096,
  iterations: 2,
  parallelism: 1,
} as const;

type MockListener = (event: unknown) => void;

interface MockElement {
  hidden: boolean;
  disabled: boolean;
  checked: boolean;
  value: string;
  type: string;
  textContent: string;
  dataset: Record<string, string>;
  style: Record<string, string>;
  attributes: Record<string, string>;
  setAttribute(name: string, value: string): void;
  addEventListener(name: string, fn: MockListener): void;
  dispatch(name: string, event: unknown): void;
  focus(): void;
}

function createMockElement(initial: Partial<MockElement> = {}): MockElement {
  const listeners = new Map<string, MockListener[]>();
  return {
    hidden: false,
    disabled: false,
    checked: true,
    value: '',
    type: 'password',
    textContent: '',
    dataset: {},
    style: {},
    attributes: {},
    setAttribute(name: string, value: string) {
      this.attributes[name] = value;
    },
    addEventListener(name: string, fn: MockListener) {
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
}

function extractOfflineScripts(html: string): {
  payloadBase64: string;
  inlineIifeScript: string;
} {
  const scriptRegex = /<script\b[^>]*>([\s\S]*?)<\/script>/gi;
  const scripts: string[] = [];
  let match: RegExpExecArray | null = scriptRegex.exec(html);
  while (match !== null) {
    scripts.push(match[1] ?? '');
    match = scriptRegex.exec(html);
  }
  expect(scripts).toHaveLength(2);
  return {
    payloadBase64: scripts[0] ?? '',
    inlineIifeScript: scripts[1] ?? '',
  };
}

function createVirtualBrowserEnv(options: {
  payloadBase64: string;
  initialKey?: string;
  subtleAvailable?: boolean;
  isFramed?: boolean;
  crossOriginTopThrows?: boolean;
  opener?: unknown;
  protocol?: string;
  captureTimers?: number[];
}) {
  const elements: Record<string, MockElement> = {
    'kilitdoc-payload': createMockElement({ textContent: options.payloadBase64 }),
    'kilitdoc-form': createMockElement(),
    'kilitdoc-key': createMockElement({ value: options.initialKey ?? '' }),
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

  const windowListeners = new Map<string, MockListener[]>();
  const revokedUrls: string[] = [];
  let downloadedBlob: Blob | null = null;
  let downloadedName = '';
  let downloadClicks = 0;

  const winObj: Record<string, unknown> = {
    opener: options.opener ?? null,
    location: { protocol: options.protocol ?? 'file:' },
    addEventListener(name: string, fn: MockListener) {
      const list = windowListeners.get(name) ?? [];
      list.push(fn);
      windowListeners.set(name, list);
    },
    setTimeout(fn: () => void, ms?: number) {
      if (options.captureTimers && typeof ms === 'number') {
        options.captureTimers.push(ms);
        return setTimeout(fn, 0);
      }
      return setTimeout(fn, ms ?? 0);
    },
    clearTimeout,
  };
  winObj['self'] = winObj;

  if (options.crossOriginTopThrows) {
    Object.defineProperty(winObj, 'top', {
      get() {
        throw new Error('SecurityError: Blocked a frame with origin');
      },
    });
  } else if (options.isFramed) {
    winObj['top'] = { location: 'https://attacker.invalid' };
  } else {
    winObj['top'] = winObj;
  }

  const cryptoObj =
    options.subtleAvailable === false ? {} : globalThis.crypto;

  const sandbox: Record<string, unknown> = {
    document: {
      readyState: 'complete',
      getElementById: (id: string) => elements[id] ?? null,
      createElement: () => ({
        href: '',
        download: '',
        rel: '',
        style: {} as Record<string, string>,
        click() {
          downloadClicks += 1;
          downloadedName = this.download;
        },
        remove() {
          // no-op
        },
      }),
      body: { appendChild: () => undefined },
      addEventListener: () => undefined,
    },
    window: winObj,
    setTimeout,
    clearTimeout,
    crypto: cryptoObj,
    TextEncoder,
    TextDecoder,
    Blob,
    URL: {
      createObjectURL: (blob: Blob) => {
        downloadedBlob = blob;
        return 'blob:kilitdoc-sim-url';
      },
      revokeObjectURL: (url: string) => {
        revokedUrls.push(url);
      },
    },
    Uint8Array,
    Uint32Array,
    Int8Array,
    DataView,
    ArrayBuffer,
    BigInt,
    Math,
    JSON,
    Date,
    Error,
    TypeError,
    RangeError,
    Promise,
    Object,
    Array,
    Number,
    String,
    RegExp,
  };
  sandbox['globalThis'] = sandbox;

  return {
    elements,
    winObj,
    sandbox,
    revokedUrls,
    getDownloadState: () => ({
      clicks: downloadClicks,
      fileName: downloadedName,
      blob: downloadedBlob,
    }),
    dispatchWindowEvent: (name: string) => {
      for (const fn of windowListeners.get(name) ?? []) {
        fn({});
      }
    },
  };
}

async function waitForCondition(
  predicate: () => boolean,
  timeoutMs = 10_000,
): Promise<void> {
  const start = Date.now();
  while (!predicate()) {
    if (Date.now() - start > timeoutMs) {
      throw new Error('Sanal tarayıcı simülasyonu zaman aşımına uğradı.');
    }
    await new Promise((resolve) => setTimeout(resolve, 15));
  }
}

describe('Ultra Güvenlik Protokolü Tur 3 — iOS, Android, Windows, Sunucu & VM Saldırı Simülasyonu', () => {
  describe('Protokol A — Windows (Masaüstü / NTFS / VM / RDP) Saldırı Simülasyonu', () => {
    it('NT nesne öneki, sürücü-göreli yol, UNC, ADS ve tam-genişlikli Unicode uzantı taklitlerini engeller', () => {
      const dangerousWinPaths = [
        '\\??\\C:\\Windows\\System32\\cmd.exe',
        'C:gizli.txt',
        'D:rapor.pdf',
        '\\\\evil.server\\share\\belge.pdf',
        '//evil.server/share/belge.pdf',
        'C:\\dir\\doc.pdf:evil.exe',
      ];
      for (const badPath of dangerousWinPaths) {
        expect(() => assertLocalSafeFilePath(badPath)).toThrow(
          expect.objectContaining({ code: 'INVALID_FILE_PATH' }),
        );
      }

      const spoofedNames = [
        'fatura.\uff45\uff58\uff45', // .ｅｘｅ
        'rapor.\uff50\uff53\uff11', // .ｐｓ１
        'belge.exe . .',
        'dokuman\u202Efdp.lnk',
      ];
      for (const name of spoofedNames) {
        expect(sanitizeDecryptedFileName(name).endsWith('.blocked.txt')).toBe(true);
        expect(sanitizeDownloadFileName(name).endsWith('.blocked.txt')).toBe(true);
      }
    });

    it('detectDangerousRuntimeFlags paketli üretimde debugger/preload/sandbox-bypass bayraklarını tespit eder ve DNS kilidi sabiti doğrudur', () => {
      expect(PRODUCTION_DNS_LOCK_SWITCH).toBe('MAP * ~NOTFOUND, EXCLUDE 127.0.0.1');

      const findings = detectDangerousRuntimeFlags(
        [
          'KilitDoc.exe',
          '--inspect',
          '--remote-debugging-port=9222',
          '--disable-web-security',
          '--no-sandbox',
        ],
        {
          NODE_OPTIONS: '--require=/tmp/hook.js',
          ELECTRON_RUN_AS_NODE: '1',
        },
        true,
      );

      expect(findings).toContain('--inspect');
      expect(findings).toContain('--remote-debugging-port');
      expect(findings).toContain('--disable-web-security');
      expect(findings).toContain('--no-sandbox');
      expect(findings).toContain('NODE_OPTIONS');
      expect(findings).toContain('ELECTRON_RUN_AS_NODE');
      // Hassas değerler sızdırılmamalı
      expect(findings.join(' ')).not.toContain('/tmp/hook.js');

      // Temiz paketli ortam -> []
      expect(detectDangerousRuntimeFlags(['KilitDoc.exe'], {}, true)).toEqual([]);

      // Geliştirme modu -> []
      expect(
        detectDangerousRuntimeFlags(
          ['electron', '--inspect'],
          { ELECTRON_RUN_AS_NODE: '1' },
          false,
        ),
      ).toEqual([]);
    });
  });

  describe('Protokol B — iOS (Safari / WKWebView / AirDrop / Files) Saldırı Simülasyonu', () => {
    it('iOS/macOS zararlı uzantılarını (.mobileconfig, .ipa, .webloc, .command, NFKC tam-genişlik) nötralize eder ve NFD Türkçe adları NFC yapar', () => {
      const iosMalicious = [
        'profil.mobileconfig',
        'sertifika.provisionprofile',
        'uygulama.ipa',
        'link.webloc',
        'betik.command',
        'otomasyon.workflow',
        'kod.scpt',
        'sahte.\uff4d\uff4f\uff42\uff49\uff4c\uff45\uff43\uff4f\uff4e\uff46\uff49\uff47', // .ｍｏｂｉｌｅｃｏｎｆｉｇ
      ];
      for (const bad of iosMalicious) {
        expect(sanitizeDecryptedFileName(bad).endsWith('.blocked.txt')).toBe(true);
        expect(sanitizeDownloadFileName(bad).endsWith('.blocked.txt')).toBe(true);
      }

      // iOS/macOS NFD ayrışmış Türkçe dosya adı -> NFC
      const nfdTurkish = 'C\u0327al\u0131s\u0327ma_2026.pdf';
      expect(sanitizeDecryptedFileName(nfdTurkish)).toBe(nfdTurkish.normalize('NFC'));
      expect(sanitizeDownloadFileName(nfdTurkish)).toBe(nfdTurkish.normalize('NFC'));
    });

    it('kısıtlı iOS WKWebView (crypto.subtle yok) ortamında formu erken kilitler ve kullanıcı uyarısı gösterir', async () => {
      const key = generateAccessKey({ length: 20 }).key;
      const keyBuf = stringToSensitiveBuffer(key);
      const sealed = await sealKdoc(
        Buffer.from('iOS WKWebView testi'),
        { originalName: 'ios.txt', extension: '.txt', mimeType: 'text/plain' },
        keyBuf,
        { kdfParams: FAST_KDF },
      );
      zeroize(keyBuf);

      const { payloadBase64, inlineIifeScript } = extractOfflineScripts(
        packageToOfflineHtml(sealed.container),
      );
      const env = createVirtualBrowserEnv({
        payloadBase64,
        subtleAvailable: false,
      });

      vm.runInNewContext(inlineIifeScript, env.sandbox);

      expect(env.elements['kilitdoc-key']!.disabled).toBe(true);
      expect(env.elements['kilitdoc-submit']!.disabled).toBe(true);
      expect(env.elements['kilitdoc-error']!.hidden).toBe(false);
      expect(env.elements['kilitdoc-error-msg']!.textContent).toContain(
        'SubtleCrypto',
      );
    });

    it('iOS Safari BFCache (pagehide) tetiklendiğinde şifreyi, başarı meta bilgisini ve Blob URL kaynağını temizler', async () => {
      const key = generateAccessKey({ length: 20 }).key;
      const keyBuf = stringToSensitiveBuffer(key);
      const sealed = await sealKdoc(
        Buffer.from('iOS Safari BFCache testi'),
        { originalName: 'bfcache.txt', extension: '.txt', mimeType: 'text/plain' },
        keyBuf,
        { kdfParams: FAST_KDF },
      );
      zeroize(keyBuf);

      const { payloadBase64, inlineIifeScript } = extractOfflineScripts(
        packageToOfflineHtml(sealed.container),
      );
      const env = createVirtualBrowserEnv({
        payloadBase64,
        initialKey: key,
        captureTimers: [],
      });

      vm.runInNewContext(inlineIifeScript, env.sandbox);
      env.elements['kilitdoc-form']!.dispatch('submit', {
        preventDefault: () => undefined,
      });

      await waitForCondition(() => env.getDownloadState().clicks === 1);
      expect(env.elements['kilitdoc-success']!.hidden).toBe(false);
      expect(env.elements['kilitdoc-success-name']!.textContent).toBe(
        'bfcache.txt',
      );

      // Sayfa geçmişine alınıyor (iOS Safari BFCache pagehide)
      env.elements['kilitdoc-key']!.value = 'KALINTI_SIFRE_123456';
      env.dispatchWindowEvent('pagehide');

      expect(env.elements['kilitdoc-key']!.value).toBe('');
      expect(env.elements['kilitdoc-success']!.hidden).toBe(true);
      expect(env.elements['kilitdoc-success-name']!.textContent).toBe('');
      expect(env.elements['kilitdoc-success-sha']!.textContent).toBe('');
      expect(env.revokedUrls).toContain('blob:kilitdoc-sim-url');
    });
  });

  describe('Protokol C — Android (Chrome / WebView) Saldırı Simülasyonu', () => {
    it('Android zararlı yan-yükleme uzantılarını (.apk, .apks, .xapk, .aab, .dex, tam-genişlikli .ａｐｋ) nötralize eder', () => {
      const androidMalicious = [
        'banka.apk',
        'paket.apks',
        'guncelleme.apkm',
        'oyun.xapk',
        'uygulama.aab',
        'classes.dex',
        'fatura.\uff41\uff50\uff4b', // .ａｐｋ
      ];
      for (const bad of androidMalicious) {
        expect(sanitizeDecryptedFileName(bad).endsWith('.blocked.txt')).toBe(true);
        expect(sanitizeDownloadFileName(bad).endsWith('.blocked.txt')).toBe(true);
      }
    });

    it('Android Chrome simülasyonunda ardışık 3 yanlış şifre artan bekleme uygular ve ardından doğru şifre belgeyi çözer', async () => {
      const key = generateAccessKey({ length: 20 }).key;
      const keyBuf = stringToSensitiveBuffer(key);
      const payloadText = 'Android Chrome kaba-kuvvet savunma doğrulaması';
      const sealed = await sealKdoc(
        Buffer.from(payloadText, 'utf8'),
        { originalName: 'android.txt', extension: '.txt', mimeType: 'text/plain' },
        keyBuf,
        { kdfParams: FAST_KDF },
      );
      zeroize(keyBuf);

      const { payloadBase64, inlineIifeScript } = extractOfflineScripts(
        packageToOfflineHtml(sealed.container),
      );
      const capturedTimers: number[] = [];
      const env = createVirtualBrowserEnv({
        payloadBase64,
        captureTimers: capturedTimers,
      });

      vm.runInNewContext(inlineIifeScript, env.sandbox);

      // 3 ardışık yanlış şifre denemesi
      for (let i = 0; i < 3; i += 1) {
        const wrongKey = `YanlisAndroidKey000${i}`;
        env.elements['kilitdoc-key']!.value = wrongKey;
        env.elements['kilitdoc-form']!.dispatch('submit', {
          preventDefault: () => undefined,
        });
        await waitForCondition(() => !env.elements['kilitdoc-key']!.disabled);
        expect(env.elements['kilitdoc-error']!.hidden).toBe(false);
        expect(env.elements['kilitdoc-error-msg']!.textContent).not.toContain(
          wrongKey,
        );
      }

      // 2. ve 3. denemelerde artan gecikme zamanlayıcısı kaydedilmiş olmalı
      expect(capturedTimers.some((ms) => ms > 0 && ms <= 500)).toBe(true);
      expect(capturedTimers.some((ms) => ms > 500 && ms <= 1500)).toBe(true);

      // Ardından doğru şifreyle belge bayt-bayt çözülmeli
      env.elements['kilitdoc-key']!.value = key;
      env.elements['kilitdoc-form']!.dispatch('submit', {
        preventDefault: () => undefined,
      });
      await waitForCondition(() => env.getDownloadState().clicks === 1);
      const downloaded = env.getDownloadState();
      expect(downloaded.fileName).toBe('android.txt');
      const text = Buffer.from(await downloaded.blob!.arrayBuffer()).toString('utf8');
      expect(text).toBe(payloadText);
    }, 20_000);
  });

  describe('Protokol D — Sunucu & Sanal Ortam (Clickjacking, Web Host, VM Flood)', () => {
    it('iframe / clickjacking (self !== top ve çapraz-köken SecurityError) durumunda formu kesin kilitler', async () => {
      const key = generateAccessKey({ length: 20 }).key;
      const keyBuf = stringToSensitiveBuffer(key);
      const sealed = await sealKdoc(
        Buffer.from('Clickjacking testi'),
        { originalName: 'frame.txt', extension: '.txt', mimeType: 'text/plain' },
        keyBuf,
        { kdfParams: FAST_KDF },
      );
      zeroize(keyBuf);

      const { payloadBase64, inlineIifeScript } = extractOfflineScripts(
        packageToOfflineHtml(sealed.container),
      );

      for (const frameOpts of [
        { isFramed: true },
        { crossOriginTopThrows: true },
      ]) {
        const env = createVirtualBrowserEnv({
          payloadBase64,
          initialKey: key,
          ...frameOpts,
        });
        vm.runInNewContext(inlineIifeScript, env.sandbox);
        env.elements['kilitdoc-form']!.dispatch('submit', {
          preventDefault: () => undefined,
        });
        expect(env.elements['kilitdoc-key']!.disabled).toBe(true);
        expect(env.elements['kilitdoc-submit']!.disabled).toBe(true);
        expect(env.elements['kilitdoc-error']!.hidden).toBe(false);
        expect(env.elements['kilitdoc-error-msg']!.textContent).toContain('iframe');
        expect(env.getDownloadState().clicks).toBe(0);
      }
    });

    it('web sunucu barındırmasında (https:) reverse-tabnabbing opener temizlenir ve data-hosted-origin işaretlenir', async () => {
      const key = generateAccessKey({ length: 20 }).key;
      const keyBuf = stringToSensitiveBuffer(key);
      const sealed = await sealKdoc(
        Buffer.from('Web host testi'),
        { originalName: 'host.txt', extension: '.txt', mimeType: 'text/plain' },
        keyBuf,
        { kdfParams: FAST_KDF },
      );
      zeroize(keyBuf);

      const { payloadBase64, inlineIifeScript } = extractOfflineScripts(
        packageToOfflineHtml(sealed.container),
      );
      const env = createVirtualBrowserEnv({
        payloadBase64,
        opener: { evil: true },
        protocol: 'https:',
      });

      vm.runInNewContext(inlineIifeScript, env.sandbox);

      expect(env.winObj['opener']).toBeNull();
      expect(env.elements['kilitdoc-form']!.attributes['data-hosted-origin']).toBe(
        'true',
      );
    });

    it('Linux/sunucu çalıştırılabilir uzantıları nötralize edilir ve VM çoklu-kullanıcı KDF seli (12 paralel) sınırlandırılır', async () => {
      const linuxMalicious = [
        'kisayol.desktop',
        'uygulama.appimage',
        'paket.deb',
        'paket.rpm',
        'kurucu.run',
        'script.py',
        'kabuk.php',
        'calistir.sh',
      ];
      for (const bad of linuxMalicious) {
        expect(sanitizeDecryptedFileName(bad).endsWith('.blocked.txt')).toBe(true);
        expect(sanitizeDownloadFileName(bad).endsWith('.blocked.txt')).toBe(true);
      }

      // 12 eşzamanlı KDF isteği -> maxConcurrent=2, maxQueueSize=4 -> 6 kabul, 6 ret
      const limiter = new RateLimiter({ maxConcurrent: 2, maxQueueSize: 4 });
      let currentActive = 0;
      let peakActive = 0;

      const results = await Promise.allSettled(
        Array.from({ length: 12 }, (_, idx) =>
          limiter.runWithGlobalLimit(async () => {
            currentActive += 1;
            if (currentActive > peakActive) {
              peakActive = currentActive;
            }
            await new Promise((resolve) => setTimeout(resolve, 15));
            currentActive -= 1;
            return idx;
          }),
        ),
      );

      const fulfilled = results.filter((r) => r.status === 'fulfilled');
      const rejected = results.filter((r) => r.status === 'rejected');
      expect(peakActive).toBeLessThanOrEqual(2);
      expect(fulfilled).toHaveLength(6);
      expect(rejected).toHaveLength(6);
    });
  });

  describe('Protokol E — Çapraz-Platform Adversarial Fuzzing (50+ Mutasyon)', () => {
    it('50 deterministik bozuk/tahrif edilmiş v1/v2 kapsayıcı Node.js ve Tarayıcı çözücülerinde çökmeden reddedilir', async () => {
      const key = generateAccessKey({ length: 20 }).key;
      const keyBuf = stringToSensitiveBuffer(key);
      const plaintext = Buffer.from(
        'Fuzzing doğrulama belgesi — 1 bit değişirse reddedilmeli.',
        'utf8',
      );
      const meta = {
        originalName: 'fuzz.txt',
        extension: '.txt',
        mimeType: 'text/plain',
      };

      const v1 = await sealKdoc(plaintext, meta, keyBuf, { kdfParams: FAST_KDF });
      const v2 = await sealKdoc(plaintext, meta, keyBuf, {
        cipherMode: 'cascade-aes-chacha',
        enablePadding: true,
        kdfParams: FAST_KDF,
      });

      const mutations: Buffer[] = [];
      // 1-10: Kesilmiş v1 kapsayıcılar
      for (let i = 1; i <= 10; i += 1) {
        const cut = Math.floor((v1.container.byteLength * i) / 11);
        mutations.push(Buffer.from(v1.container.subarray(0, cut)));
      }
      // 11-25: v1 üzerinde tek-bit çevirmeleri (başlık, salt, nonce, ciphertext, tag)
      for (let i = 0; i < 15; i += 1) {
        const m = Buffer.from(v1.container);
        const pos = (i * 11 + 4) % m.byteLength;
        m[pos] = (m[pos] ?? 0) ^ (1 << (i % 8));
        mutations.push(m);
      }
      // 26-40: v2 Cascade+PADME üzerinde tek-bit çevirmeleri
      for (let i = 0; i < 15; i += 1) {
        const m = Buffer.from(v2.container);
        const pos = (i * 257 + 5) % m.byteLength;
        m[pos] = (m[pos] ?? 0) ^ (1 << (i % 8));
        mutations.push(m);
      }
      // 41-45: Sürüm/algoritma/uzunluk sahtecilikleri
      const badVer = Buffer.from(v1.container);
      badVer.writeUInt16BE(0x9999, 4);
      mutations.push(badVer);

      const badKdf = Buffer.from(v1.container);
      badKdf.writeUInt8(0xff, 8);
      mutations.push(badKdf);

      const badCipher = Buffer.from(v1.container);
      badCipher.writeUInt8(0xff, 9);
      mutations.push(badCipher);

      const badLen = Buffer.from(v1.container);
      badLen.writeBigUInt64BE(BigInt(KDOC_HEADER_SIZE + 999999), 46);
      mutations.push(badLen);

      const badMem = Buffer.from(v1.container);
      badMem.writeUInt32BE(0x7fffffff, 10);
      mutations.push(badMem);

      // 46-52: Tamamen rastgele veya boş veriler
      mutations.push(Buffer.alloc(0));
      mutations.push(Buffer.from('KDOC'));
      for (let i = 0; i < 5; i += 1) {
        mutations.push(crypto.randomBytes(16 + i * 37));
      }

      expect(mutations.length).toBeGreaterThanOrEqual(50);

      for (const badPayload of mutations) {
        await expect(openKdoc(badPayload, keyBuf)).rejects.toThrow();
        await expect(decryptKdocInBrowser(badPayload, key)).rejects.toThrow();
      }

      zeroize(keyBuf);
    }, 30_000);
  });

  describe('Protokol F — Nihai Kapanış Kontrolleri (SEC-19..SEC-22)', () => {
    it('[SEC-19] generateQrMatrix 16-32 karakterlik anahtarlar için geçerli matris üretir ve >84 baytta RangeError fırlatır', () => {
      for (const length of [16, 20, 24, 32]) {
        const key = generateAccessKey({ length }).key;
        const result = generateQrMatrix(key);
        expect(result.size).toBeGreaterThanOrEqual(21);
        expect(result.modules).toHaveLength(result.size);
        expect(result.modules[0]).toHaveLength(result.size);
      }
      expect(() => generateQrMatrix('A'.repeat(85))).toThrow(RangeError);
    });

    it('[SEC-20] non-plain nesneleri reddeder, drop kayıt defterinde dizinleri reddeder ve ClipboardGuard geçici kilit sonrası yeniden dener', async () => {
      expect(() => validateEncryptFileRequest(new Date())).toThrow(
        expect.objectContaining({ code: 'INVALID_IPC_PAYLOAD' }),
      );
      expect(() => validateDecryptFileRequest(new Map())).toThrow(
        expect.objectContaining({ code: 'INVALID_IPC_PAYLOAD' }),
      );

      // INTERNAL_REGISTER_DROPPED_FILE: dizin -> false, gerçek dosya -> true
      const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'kilitdoc-drop-'));
      try {
        const realFile = path.join(tmpDir, 'belge.txt');
        await fs.writeFile(realFile, 'test', 'utf8');
        const approvedPaths = new ApprovedPathRegistry();
        const listeners = new Map<string, (ev: IpcMainEvent, arg: unknown) => void>();
        const uiEntryUrl =
          process.platform === 'win32'
            ? 'file:///C:/app/dist/ui/index.html'
            : 'file:///app/dist/ui/index.html';

        registerIpcHandlers({
          ipcMain: {
            handle: () => undefined,
            removeHandler: () => undefined,
            on: (ch, fn) => {
              listeners.set(ch, fn as (ev: IpcMainEvent, arg: unknown) => void);
              return undefined as never;
            },
            removeAllListeners: () => undefined as never,
          },
          dialog: {
            showOpenDialog: async () => ({ canceled: true, filePaths: [] }),
            showSaveDialog: async () => ({ canceled: true, filePath: '' }),
          },
          app: { getVersion: () => '0.2.0' },
          devOrigin: null,
          allowedUiEntryUrl: uiEntryUrl,
          approvedPaths,
          viewOnceManager: new ViewOnceKeyManager({ sessionTtlMs: 0 }),
          clipboardGuard: new ClipboardGuard({
            readText: () => '',
            writeText: () => undefined,
          }),
        });

        const dropHandler = listeners.get(IPC_CHANNELS.INTERNAL_REGISTER_DROPPED_FILE)!;
        const mainFrame = { url: uiEntryUrl };

        const dirEvent = {
          senderFrame: mainFrame,
          sender: { mainFrame },
          returnValue: undefined as unknown,
        } as unknown as IpcMainEvent;
        dropHandler(dirEvent, tmpDir);
        expect(dirEvent.returnValue).toBe(false);
        expect(approvedPaths.isApproved(tmpDir)).toBe(false);

        const fileEvent = {
          senderFrame: mainFrame,
          sender: { mainFrame },
          returnValue: undefined as unknown,
        } as unknown as IpcMainEvent;
        dropHandler(fileEvent, realFile);
        expect(fileEvent.returnValue).toBe(true);
        expect(approvedPaths.isApproved(realFile)).toBe(true);
      } finally {
        await fs.rm(tmpDir, { recursive: true, force: true });
      }

      // ClipboardGuard: geçici OS kilit hatasında yeniden deneyip temizler
      vi.useFakeTimers();
      try {
        let clip = '';
        let readCalls = 0;
        const guard = new ClipboardGuard({
          readText: () => {
            readCalls += 1;
            if (readCalls === 1) {
              throw new Error('EBUSY: clipboard locked');
            }
            return clip;
          },
          writeText: (val: string) => {
            clip = val;
          },
          clear: () => {
            clip = '';
          },
        });

        await guard.copySensitive('SecretKey_1234567890', 5);
        expect(clip).toBe('SecretKey_1234567890');

        await vi.advanceTimersByTimeAsync(5000);
        // İlk okuma kilitli olduğu için henüz silinmedi ama armed durumda
        expect(readCalls).toBe(1);
        expect(guard.isArmed).toBe(true);

        await vi.advanceTimersByTimeAsync(1000);
        expect(readCalls).toBe(2);
        expect(clip).toBe('');
        expect(guard.isArmed).toBe(false);
      } finally {
        vi.useRealTimers();
      }
    });

    it('[SEC-21] assertOfflineHtmlSecurity dinamik kod, DOM XSS yutakları ve tarayıcı depolama API kullanımlarını reddeder', async () => {
      const keyBuf = stringToSensitiveBuffer(generateAccessKey({ length: 20 }).key);
      try {
        const sealed = await sealKdoc(
          Buffer.from('sec21'),
          { originalName: 's21.txt', extension: '.txt', mimeType: 'text/plain' },
          keyBuf,
          { kdfParams: FAST_KDF },
        );
        const baseHtml = packageToOfflineHtml(sealed.container);
        assertOfflineHtmlSecurity(baseHtml);

        const forbiddenSnippets = [
          'ev' + 'al("1")',
          'new ' + 'Function("return 1")',
          'el.inner' + 'HTML = x',
          'local' + 'Storage.setItem("k","v")',
          'session' + 'Storage.getItem("k")',
          'indexed' + 'DB.open("db")',
          'document.' + 'cookie',
        ];
        for (const snippet of forbiddenSnippets) {
          expect(() =>
            assertOfflineHtmlSecurity(`${baseHtml}<!-- ${snippet} -->`),
          ).toThrow();
        }
      } finally {
        zeroize(keyBuf);
      }
    });

    it('[SEC-22] PRODUCTION_CSP worker/child/frame/media yasaklarını içerir ve sealKdoc null/aşırı uzun dosya adını reddeder', async () => {
      expect(PRODUCTION_CSP).toContain("worker-src 'none'");
      expect(PRODUCTION_CSP).toContain("child-src 'none'");
      expect(PRODUCTION_CSP).toContain("frame-src 'none'");
      expect(PRODUCTION_CSP).toContain("media-src 'none'");

      const keyBuf = stringToSensitiveBuffer(generateAccessKey({ length: 20 }).key);
      try {
        await expect(
          sealKdoc(
            Buffer.from('test'),
            {
              originalName: 'evil\0name.txt',
              extension: '.txt',
              mimeType: 'text/plain',
            },
            keyBuf,
            { kdfParams: FAST_KDF },
          ),
        ).rejects.toMatchObject({ code: 'INVALID_FORMAT' });

        await expect(
          sealKdoc(
            Buffer.from('test'),
            {
              originalName: `${'a'.repeat(1025)}.txt`,
              extension: '.txt',
              mimeType: 'text/plain',
            },
            keyBuf,
            { kdfParams: FAST_KDF },
          ),
        ).rejects.toMatchObject({ code: 'INVALID_FORMAT' });
      } finally {
        zeroize(keyBuf);
      }
    });
  });
});
