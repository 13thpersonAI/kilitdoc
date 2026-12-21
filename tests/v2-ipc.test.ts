import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import type { IpcMainInvokeEvent } from 'electron';
import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  ARGON2ID_PROFILES,
  isKilitDocError,
  ViewOnceKeyManager,
} from '../src/core/index';
import { ClipboardGuard } from '../src/main/clipboardGuard';
import {
  registerIpcHandlers,
  validateDecryptFileRequest,
  validateEncryptFileRequest,
  validateInspectKdocRequest,
  validateSetContentProtectionRequest,
  type ContentProtectionController,
} from '../src/main/ipc';
import {
  DEFAULT_RATE_LIMIT_DELAYS_MS,
  RateLimiter,
} from '../src/main/rateLimiter';
import {
  IPC_CHANNELS,
  type ContentProtectionState,
  type CryptoSelfTestReport,
  type DecryptFileResult,
  type EncryptFileResult,
  type GenerateKeyfileResult,
  type InspectKdocResult,
  type SelectKeyfileResult,
} from '../src/shared/ipc-types';

function expectErrorCode(fn: () => unknown, expectedCode: string): void {
  try {
    fn();
    expect.fail(`Beklenen hata kodu fırlatılmadı: ${expectedCode}`);
  } catch (error: unknown) {
    expect(isKilitDocError(error)).toBe(true);
    if (isKilitDocError(error)) {
      expect(error.code).toBe(expectedCode);
    }
  }
}

type IpcListener = (event: IpcMainInvokeEvent, ...args: unknown[]) => unknown;

function createTrustedEvent(): IpcMainInvokeEvent {
  return {
    senderFrame: { url: 'file:///C:/app/dist/ui/index.html' },
    sender: {
      isDestroyed: () => false,
      send: () => undefined,
    },
  } as unknown as IpcMainInvokeEvent;
}

function createUntrustedEvent(): IpcMainInvokeEvent {
  return {
    senderFrame: { url: 'https://evil.example/phish.html' },
    sender: {
      isDestroyed: () => false,
      send: () => undefined,
    },
  } as unknown as IpcMainInvokeEvent;
}

describe('v2.0 — RateLimiter Anti-Brute-Force testleri', () => {
  it('dosya yolu bazlı [0, 500, 1500, 3000, 5000] ms artan bekleme uygular ve başarılı çözmede sıfırlar', async () => {
    expect(DEFAULT_RATE_LIMIT_DELAYS_MS).toEqual([0, 500, 1500, 3000, 5000]);

    const recordedSleeps: number[] = [];
    const limiter = new RateLimiter({
      sleep: async (ms: number) => {
        recordedSleeps.push(ms);
      },
    });

    const docA = 'C:\\kasa\\belge-a.kdoc';
    const docB = 'C:\\kasa\\belge-b.kdoc';

    expect(limiter.getPendingDelayMs(docA)).toBe(0);
    expect(limiter.getPendingDelayMs(docB)).toBe(0);

    // Ardışık başarısız denemeler tavan değer olan 5000 ms'ye kadar artmalı
    expect(await limiter.applyFailureDelay(docA)).toBe(500);
    expect(limiter.getPendingDelayMs(docA)).toBe(500);

    expect(await limiter.applyFailureDelay(docA)).toBe(1500);
    expect(limiter.getPendingDelayMs(docA)).toBe(1500);

    expect(await limiter.applyFailureDelay(docA)).toBe(3000);
    expect(await limiter.applyFailureDelay(docA)).toBe(5000);
    expect(await limiter.applyFailureDelay(docA)).toBe(5000);
    expect(recordedSleeps).toEqual([500, 1500, 3000, 5000, 5000]);

    // Farklı dosya bağımsız takip edilmeli
    expect(limiter.getPendingDelayMs(docB)).toBe(0);
    expect(limiter.recordFailure(docB)).toBe(500);
    expect(limiter.getPendingDelayMs(docB)).toBe(500);

    // Başarılı çözmede yalnızca ilgili dosya sıfırlanmalı
    limiter.reset(docA);
    expect(limiter.getPendingDelayMs(docA)).toBe(0);
    expect(limiter.getPendingDelayMs(docB)).toBe(500);

    // clearAll tüm sayaçları sıfırlamalı
    limiter.clearAll();
    expect(limiter.getPendingDelayMs(docB)).toBe(0);
  });
});

describe('v2.0 — IPC şema doğrulama testleri', () => {
  it('.kdoc.html ile Çift Kaskad, PADME veya Keyfile kombinasyonlarını reddeder, Argon2id profillerini kabul eder', () => {
    const baseHtmlRequest = {
      inputPath: 'C:\\belgeler\\sozlesme.pdf',
      keyLength: 20,
      alphabetProfile: 'readable-safe',
      anonymousOutputName: false,
      outputFormat: 'kdoc-html',
    };

    // Argon2id profilleri .kdoc.html ile desteklenmeli
    const validHtmlHigh = validateEncryptFileRequest({
      ...baseHtmlRequest,
      securityProfile: 'high',
    });
    expect(validHtmlHigh.securityProfile).toBe('high');
    expect(validHtmlHigh.cipherMode).toBe('aes-256-gcm');

    const validHtmlParanoid = validateEncryptFileRequest({
      ...baseHtmlRequest,
      securityProfile: 'paranoid',
    });
    expect(validHtmlParanoid.securityProfile).toBe('paranoid');

    // Çift Kaskad -> red
    try {
      validateEncryptFileRequest({
        ...baseHtmlRequest,
        cipherMode: 'cascade-aes-chacha',
      });
      expect.fail('.kdoc.html + cascade-aes-chacha reddedilmeliydi.');
    } catch (error: unknown) {
      expect(isKilitDocError(error)).toBe(true);
      if (isKilitDocError(error)) {
        expect(error.code).toBe('INVALID_IPC_PAYLOAD');
        expect(error.message).toContain('.kdoc.html');
        expect(error.message).toContain('Çift Kaskad');
      }
    }

    // PADME -> red
    expectErrorCode(
      () =>
        validateEncryptFileRequest({
          ...baseHtmlRequest,
          enablePadding: true,
        }),
      'INVALID_IPC_PAYLOAD',
    );

    // Keyfile -> red
    expectErrorCode(
      () =>
        validateEncryptFileRequest({
          ...baseHtmlRequest,
          keyfilePath: 'C:\\kasa\\anahtar.kkey',
        }),
      'INVALID_IPC_PAYLOAD',
    );
  });

  it('geçersiz v2.0 alanlarını, inspect-kdoc ve set-content-protection yüklerini reddeder', () => {
    const baseValid = {
      inputPath: 'C:\\belgeler\\rapor.txt',
      keyLength: 20,
      alphabetProfile: 'readable-safe',
      anonymousOutputName: false,
    };

    expectErrorCode(
      () =>
        validateEncryptFileRequest({
          ...baseValid,
          securityProfile: 'ultra-mega',
        }),
      'INVALID_IPC_PAYLOAD',
    );
    expectErrorCode(
      () =>
        validateEncryptFileRequest({
          ...baseValid,
          cipherMode: 'rc4',
        }),
      'INVALID_IPC_PAYLOAD',
    );
    expectErrorCode(
      () =>
        validateEncryptFileRequest({
          ...baseValid,
          enablePadding: 'yes',
        }),
      'INVALID_IPC_PAYLOAD',
    );
    expectErrorCode(
      () =>
        validateEncryptFileRequest({
          ...baseValid,
          keyfilePath: 'C:\\bad\0path.kkey',
        }),
      'INVALID_FILE_PATH',
    );

    expectErrorCode(
      () =>
        validateDecryptFileRequest({
          inputPath: 'C:\\belgeler\\paket.kdoc',
          accessKey: '1234567890123456',
          keyfilePath: '',
        }),
      'INVALID_FILE_PATH',
    );

    expect(
      validateInspectKdocRequest({ inputPath: 'C:\\belgeler\\paket.kdoc' }),
    ).toEqual({ inputPath: 'C:\\belgeler\\paket.kdoc' });
    expect(
      validateInspectKdocRequest({ inputPath: 'C:\\belgeler\\paket.kdoc.html' }),
    ).toEqual({ inputPath: 'C:\\belgeler\\paket.kdoc.html' });
    expectErrorCode(
      () => validateInspectKdocRequest({ inputPath: 'C:\\belgeler\\rapor.pdf' }),
      'UNSUPPORTED_FILE_TYPE',
    );
    expectErrorCode(() => validateInspectKdocRequest(null), 'INVALID_IPC_PAYLOAD');

    expect(validateSetContentProtectionRequest({ enabled: false })).toEqual({
      enabled: false,
    });
    expectErrorCode(
      () => validateSetContentProtectionRequest({ enabled: 'true' }),
      'INVALID_IPC_PAYLOAD',
    );
    expectErrorCode(
      () => validateSetContentProtectionRequest(undefined),
      'INVALID_IPC_PAYLOAD',
    );
  });
});

describe('v2.0 — Yeni Electron IPC işleyicileri uçtan uca testleri', () => {
  let tempDir: string | null = null;

  afterEach(async () => {
    if (tempDir !== null) {
      await fs.rm(tempDir, { recursive: true, force: true });
      tempDir = null;
    }
  });

  function createHarness(options?: {
    openPaths?: string[];
    savePaths?: string[];
    rateLimiter?: RateLimiter;
    contentProtection?: ContentProtectionController;
  }) {
    const handlers = new Map<string, IpcListener>();
    const openQueue = [...(options?.openPaths ?? [])];
    const saveQueue = [...(options?.savePaths ?? [])];
    let clipboardContent = '';

    const mockIpcMain = {
      handle: (channel: string, listener: IpcListener) => {
        handlers.set(channel, listener);
      },
      removeHandler: (channel: string) => {
        handlers.delete(channel);
      },
    };

    const mockDialog = {
      showOpenDialog: async () => {
        const next = openQueue.shift();
        if (!next) {
          return { canceled: true, filePaths: [] };
        }
        return { canceled: false, filePaths: [next] };
      },
      showSaveDialog: async () => {
        const next = saveQueue.shift();
        if (!next) {
          return { canceled: true, filePath: undefined };
        }
        return { canceled: false, filePath: next };
      },
    };

    const viewOnceManager = new ViewOnceKeyManager({ sessionTtlMs: 0 });
    const clipboardGuard = new ClipboardGuard({
      readText: () => clipboardContent,
      writeText: (val: string) => {
        clipboardContent = val;
      },
      clear: () => {
        clipboardContent = '';
      },
    });

    registerIpcHandlers({
      ipcMain: mockIpcMain,
      dialog: mockDialog as never,
      app: { getVersion: () => '2.0.0' },
      devOrigin: null,
      viewOnceManager,
      clipboardGuard,
      ...(options?.rateLimiter !== undefined
        ? { rateLimiter: options.rateLimiter }
        : {}),
      ...(options?.contentProtection !== undefined
        ? { contentProtection: options.contentProtection }
        : {}),
    });

    return { handlers, viewOnceManager };
  }

  it('kilitdoc:generate-keyfile -> 64 bayt dosya üretir ve kilitdoc:select-keyfile ile doğrulanır', async () => {
    tempDir = await fs.mkdtemp(path.join(os.tmpdir(), 'kilitdoc-v2-keyfile-'));
    const generatedKeyfilePath = path.join(tempDir, 'kilitdoc-anahtar.kkey');
    const emptyFilePath = path.join(tempDir, 'bos.kkey');
    await fs.writeFile(emptyFilePath, Buffer.alloc(0));

    const { handlers } = createHarness({
      savePaths: [generatedKeyfilePath],
      openPaths: [generatedKeyfilePath, emptyFilePath],
    });
    const event = createTrustedEvent();

    const genHandler = handlers.get(IPC_CHANNELS.GENERATE_KEYFILE);
    expect(genHandler).toBeDefined();

    const genResult = (await genHandler!(event)) as GenerateKeyfileResult;
    expect(genResult.canceled).toBe(false);
    if (genResult.canceled) {
      throw new Error('Beklenmeyen iptal');
    }
    expect(genResult.filePath).toBe(generatedKeyfilePath);
    expect(genResult.name).toBe('kilitdoc-anahtar.kkey');
    expect(genResult.size).toBe(64);

    const diskBytes = await fs.readFile(generatedKeyfilePath);
    expect(diskBytes.byteLength).toBe(64);
    expect(diskBytes.every((b) => b === 0)).toBe(false);

    const selectHandler = handlers.get(IPC_CHANNELS.SELECT_KEYFILE);
    expect(selectHandler).toBeDefined();

    const selectResult = (await selectHandler!(event)) as SelectKeyfileResult;
    expect(selectResult).toEqual({
      canceled: false,
      filePath: generatedKeyfilePath,
      name: 'kilitdoc-anahtar.kkey',
      size: 64,
    });

    // Boş dosya reddedilmeli
    await expect(selectHandler!(event)).rejects.toThrow(/EMPTY_FILE/);
  });

  it(
    'Paranoid + Çift Kaskad + PADME + Keyfile şifreleme -> inspect-kdoc -> KEYFILE_REQUIRED -> artan bekleme -> tam çözme',
    async () => {
      tempDir = await fs.mkdtemp(path.join(os.tmpdir(), 'kilitdoc-v2-e2e-'));
      const sourcePath = path.join(tempDir, 'ultra-gizli.txt');
      const keyfilePath = path.join(tempDir, 'master.kkey');
      const wrongKeyfilePath = path.join(tempDir, 'yanlis.kkey');
      const kdocPath = path.join(tempDir, 'ultra-gizli.kdoc');
      const restoredPath = path.join(tempDir, 'cozulmus-ultra.txt');

      const originalText =
        'KilitDoc v2.0 Ultra Pro — Paranoid + Çift Kaskad + PADME + Keyfile 2FA doğrulama!';
      await fs.writeFile(sourcePath, originalText, 'utf8');
      await fs.writeFile(wrongKeyfilePath, Buffer.alloc(64, 0xaa));

      const sleepDelays: number[] = [];
      const rateLimiter = new RateLimiter({
        sleep: async (ms: number) => {
          sleepDelays.push(ms);
        },
      });

      const { handlers } = createHarness({
        savePaths: [keyfilePath, kdocPath, restoredPath],
        rateLimiter,
      });
      const event = createTrustedEvent();

      // 1) Keyfile üret
      const genResult = (await handlers.get(IPC_CHANNELS.GENERATE_KEYFILE)!(
        event,
      )) as GenerateKeyfileResult;
      expect(genResult.canceled).toBe(false);

      // 2) Paranoid + Cascade + PADME + Keyfile ile şifrele
      const encryptResult = (await handlers.get(IPC_CHANNELS.ENCRYPT_FILE)!(
        event,
        {
          inputPath: sourcePath,
          keyLength: 24,
          alphabetProfile: 'extended-safe',
          anonymousOutputName: false,
          securityProfile: 'paranoid',
          cipherMode: 'cascade-aes-chacha',
          enablePadding: true,
          keyfilePath,
          operationId: 'op-v2-enc',
        },
      )) as EncryptFileResult;

      expect(encryptResult.canceled).toBe(false);
      if (encryptResult.canceled) {
        throw new Error('Beklenmeyen iptal');
      }
      expect(encryptResult.securityProfile).toBe('paranoid');
      expect(encryptResult.cipherMode).toBe('cascade-aes-chacha');
      expect(encryptResult.isPadded).toBe(true);
      expect(encryptResult.usedKeyfile).toBe(true);
      expect(encryptResult.outputPath).toBe(kdocPath);

      // 3) inspect-kdoc (şifre istemeden başlık denetimi)
      const inspectResult = (await handlers.get(IPC_CHANNELS.INSPECT_KDOC)!(
        event,
        { inputPath: kdocPath },
      )) as InspectKdocResult;

      const diskStat = await fs.stat(kdocPath);
      expect(inspectResult).toEqual({
        version: 2,
        cipherMode: 'cascade-aes-chacha',
        securityProfile: 'paranoid',
        memoryKiB: ARGON2ID_PROFILES.paranoid.memoryKiB,
        iterations: ARGON2ID_PROFILES.paranoid.iterations,
        parallelism: ARGON2ID_PROFILES.paranoid.parallelism,
        requiresKeyfile: true,
        isPadded: true,
        totalSize: diskStat.size,
        sourceFormat: 'kdoc',
      });

      const decryptHandler = handlers.get(IPC_CHANNELS.DECRYPT_FILE)!;

      // 4) Keyfile olmadan çözme -> KEYFILE_REQUIRED (rate limiter tetiklenmez)
      await expect(
        decryptHandler(event, {
          inputPath: kdocPath,
          accessKey: encryptResult.oneTimeKey,
        }),
      ).rejects.toThrow(
        /\[KEYFILE_REQUIRED\] Bu belge 2\. Faktör Anahtar Dosyası \(Keyfile\) gerektiriyor/,
      );
      expect(sleepDelays).toEqual([]);
      expect(rateLimiter.getPendingDelayMs(kdocPath)).toBe(0);

      // 5) Yanlış Keyfile ile çözme -> AUTH_FAILED + RateLimiter 500ms gecikme
      await expect(
        decryptHandler(event, {
          inputPath: kdocPath,
          accessKey: encryptResult.oneTimeKey,
          keyfilePath: wrongKeyfilePath,
        }),
      ).rejects.toThrow(/AUTH_FAILED/);
      expect(sleepDelays).toEqual([500]);
      expect(rateLimiter.getPendingDelayMs(kdocPath)).toBe(500);

      // 6) Yanlış anahtarla ikinci deneme -> AUTH_FAILED + RateLimiter 1500ms gecikme
      await expect(
        decryptHandler(event, {
          inputPath: kdocPath,
          accessKey: 'YanlisAnahtar_0000000000',
          keyfilePath,
        }),
      ).rejects.toThrow(/AUTH_FAILED/);
      expect(sleepDelays[0]).toBe(500);
      expect(sleepDelays[sleepDelays.length - 1]).toBe(1500);
      expect(sleepDelays.length).toBeGreaterThanOrEqual(2);
      expect(rateLimiter.getPendingDelayMs(kdocPath)).toBe(1500);

      // 7) Doğru Keyfile + doğru anahtar -> bayt-bayt çözme ve sayaç sıfırlama
      const decryptResult = (await decryptHandler(event, {
        inputPath: kdocPath,
        accessKey: encryptResult.oneTimeKey,
        keyfilePath,
        operationId: 'op-v2-dec',
      })) as DecryptFileResult;

      expect(decryptResult.canceled).toBe(false);
      if (decryptResult.canceled) {
        throw new Error('Beklenmeyen iptal');
      }
      expect(decryptResult.outputPath).toBe(restoredPath);
      expect(rateLimiter.getPendingDelayMs(kdocPath)).toBe(0);

      const restoredText = await fs.readFile(restoredPath, 'utf8');
      expect(restoredText).toBe(originalText);
    },
    30_000,
  );

  it('kilitdoc:inspect-kdoc .kdoc.html paketlerini de şifre istemeden inceler', async () => {
    tempDir = await fs.mkdtemp(path.join(os.tmpdir(), 'kilitdoc-v2-html-'));
    const sourcePath = path.join(tempDir, 'not.txt');
    const htmlPath = path.join(tempDir, 'not.kdoc.html');
    await fs.writeFile(sourcePath, 'HTML paket inspect testi', 'utf8');

    const { handlers } = createHarness({ savePaths: [htmlPath] });
    const event = createTrustedEvent();

    const encryptResult = (await handlers.get(IPC_CHANNELS.ENCRYPT_FILE)!(
      event,
      {
        inputPath: sourcePath,
        keyLength: 20,
        alphabetProfile: 'readable-safe',
        anonymousOutputName: false,
        outputFormat: 'kdoc-html',
        securityProfile: 'standard',
      },
    )) as EncryptFileResult;
    expect(encryptResult.canceled).toBe(false);

    const inspected = (await handlers.get(IPC_CHANNELS.INSPECT_KDOC)!(event, {
      inputPath: htmlPath,
    })) as InspectKdocResult;

    expect(inspected.version).toBe(1);
    expect(inspected.cipherMode).toBe('aes-256-gcm');
    expect(inspected.securityProfile).toBe('standard');
    expect(inspected.requiresKeyfile).toBe(false);
    expect(inspected.isPadded).toBe(false);
    expect(inspected.sourceFormat).toBe('kdoc-html');
    expect(inspected.totalSize).toBeGreaterThan(54);
  });

  it('kilitdoc:run-self-test 6/6 kriptografik öz-denetimden geçer', async () => {
    const { handlers } = createHarness();
    const event = createTrustedEvent();

    const report = (await handlers.get(IPC_CHANNELS.RUN_SELF_TEST)!(
      event,
    )) as CryptoSelfTestReport;

    expect(report.passed).toBe(true);
    expect(report.checks).toHaveLength(6);
    expect(report.checks.every((check) => check.passed)).toBe(true);
    expect(report.totalDurationMs).toBeGreaterThanOrEqual(0);
    expect(report.timestamp).toMatch(/^\d{4}-\d{2}-\d{2}T/);
  });

  it('kilitdoc:get-content-protection ve kilitdoc:set-content-protection toggle durumunu yönetir', () => {
    let protectedState = true;
    const setSpy = vi.fn((enabled: boolean) => {
      protectedState = enabled;
      return protectedState;
    });

    const { handlers } = createHarness({
      contentProtection: {
        getEnabled: () => protectedState,
        setEnabled: setSpy,
      },
    });
    const event = createTrustedEvent();

    const getHandler = handlers.get(IPC_CHANNELS.GET_CONTENT_PROTECTION)!;
    const setHandler = handlers.get(IPC_CHANNELS.SET_CONTENT_PROTECTION)!;

    expect(getHandler(event) as ContentProtectionState).toEqual({
      enabled: true,
    });

    expect(
      setHandler(event, { enabled: false }) as ContentProtectionState,
    ).toEqual({ enabled: false });
    expect(setSpy).toHaveBeenLastCalledWith(false);
    expect(getHandler(event) as ContentProtectionState).toEqual({
      enabled: false,
    });

    expect(
      setHandler(event, { enabled: true }) as ContentProtectionState,
    ).toEqual({ enabled: true });
    expect(setSpy).toHaveBeenLastCalledWith(true);
    expect(getHandler(event) as ContentProtectionState).toEqual({
      enabled: true,
    });
  });

  it('yetkisiz gönderici (untrusted origin) tüm yeni v2.0 IPC kanallarında UNAUTHORIZED_IPC ile reddedilir', async () => {
    const { handlers } = createHarness();
    const evilEvent = createUntrustedEvent();

    await expect(
      handlers.get(IPC_CHANNELS.SELECT_KEYFILE)!(evilEvent),
    ).rejects.toThrow(/UNAUTHORIZED_IPC/);
    await expect(
      handlers.get(IPC_CHANNELS.GENERATE_KEYFILE)!(evilEvent),
    ).rejects.toThrow(/UNAUTHORIZED_IPC/);
    await expect(
      handlers.get(IPC_CHANNELS.INSPECT_KDOC)!(evilEvent, {
        inputPath: 'C:\\a.kdoc',
      }),
    ).rejects.toThrow(/UNAUTHORIZED_IPC/);
    await expect(
      handlers.get(IPC_CHANNELS.RUN_SELF_TEST)!(evilEvent),
    ).rejects.toThrow(/UNAUTHORIZED_IPC/);
    expect(() =>
      handlers.get(IPC_CHANNELS.SET_CONTENT_PROTECTION)!(evilEvent, {
        enabled: false,
      }),
    ).toThrow(/UNAUTHORIZED_IPC/);
    expect(() =>
      handlers.get(IPC_CHANNELS.GET_CONTENT_PROTECTION)!(evilEvent),
    ).toThrow(/UNAUTHORIZED_IPC/);
  });
});
