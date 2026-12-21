import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import type { IpcMainInvokeEvent } from 'electron';
import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  buildDefaultKdocFileName,
  DOCUMENT_MIME_TYPES,
  generateAnonymousKdocFileName,
  isKilitDocError,
  MAX_DOCUMENT_SIZE_BYTES,
  readValidatedDocumentFile,
  resolveSafeOutputPath,
  sanitizeOutputFileName,
  stringToSensitiveBuffer,
  SUPPORTED_DOCUMENT_EXTENSIONS,
  validateDocumentContent,
  validateDocumentExtension,
  validateFileSize,
  validateKdocExtension,
  validateKdocMagicBytes,
  ViewOnceKeyManager,
  writeFileAtomic,
} from '../src/core/index';
import {
  ClipboardGuard,
  type ClipboardAdapter,
} from '../src/main/clipboardGuard';
import {
  assertTrustedIpcSender,
  formatSafeIpcError,
  registerIpcHandlers,
  validateConfirmKeyViewedRequest,
  validateCopyKeyRequest,
  validateDecryptFileRequest,
  validateEncryptFileRequest,
  validateSelectFileRequest,
} from '../src/main/ipc';
import {
  IPC_CHANNELS,
  type DecryptFileResult,
  type EncryptFileResult,
  type OperationProgress,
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

async function expectAsyncErrorCode(
  fn: () => Promise<unknown>,
  expectedCode: string,
): Promise<void> {
  try {
    await fn();
    expect.fail(`Beklenen asenkron hata kodu fırlatılmadı: ${expectedCode}`);
  } catch (error: unknown) {
    expect(isKilitDocError(error)).toBe(true);
    if (isKilitDocError(error)) {
      expect(error.code).toBe(expectedCode);
    }
  }
}

describe('Faz 3 — ViewOnceKeyManager yaşam döngüsü testleri', () => {
  afterEach(() => {
    vi.useRealTimers();
  });

  it('ilk consumeOnce/revealOnce çağrısında anahtarı döner, ikinci çağrıda KEY_ALREADY_CONSUMED fırlatır', () => {
    const manager = new ViewOnceKeyManager({ sessionTtlMs: 0 });
    const secret = 'K7mP!x9Qr2#vN4wZ8tB@';
    const keyBuf = stringToSensitiveBuffer(secret);

    const sessionId = manager.createSession(keyBuf);
    expect(sessionId).toMatch(/^[0-9a-f]{32}$/);
    expect(manager.getSessionState(sessionId)).toBe('CREATED');

    const firstReveal = manager.consumeOnce(sessionId);
    expect(firstReveal).toBe(secret);
    expect(manager.getSessionState(sessionId)).toBe('REVEALED_ONCE');

    // İkinci çağrı kesin reddedilmeli ve hata mesajı anahtarı sızdırmamalı
    try {
      manager.consumeOnce(sessionId);
      expect.fail('İkinci consumeOnce çağrısı reddedilmeliydi.');
    } catch (error: unknown) {
      expect(isKilitDocError(error)).toBe(true);
      if (isKilitDocError(error)) {
        expect(error.code).toBe('KEY_ALREADY_CONSUMED');
        expect(error.message).not.toContain(secret);
      }
    }

    // revealOnce alias'ı da reddedilmeli
    expectErrorCode(() => manager.revealOnce(sessionId), 'KEY_ALREADY_CONSUMED');

    // Onay öncesi ana süreç içi pano kopyalaması çalışmaya devam eder
    expect(manager.readForClipboard(sessionId)).toBe(secret);

    // Onay sonrası tampon sıfırlanır ve oturum kalıcı silinir
    expect(manager.confirmAndDestroy(sessionId)).toBe(true);
    expect(manager.confirmAndDestroy(sessionId)).toBe(false);
    expect(manager.getSessionState(sessionId)).toBe('DESTROYED');
    expect(manager.activeSessionCount).toBe(0);
    expect(keyBuf.every((byte) => byte === 0)).toBe(true);

    expectErrorCode(
      () => manager.readForClipboard(sessionId),
      'KEY_ALREADY_CONSUMED',
    );
    expectErrorCode(() => manager.consumeOnce(sessionId), 'KEY_ALREADY_CONSUMED');
  });

  it('destroyAll tüm aktif oturumların dahili Buffer verilerini 0x00 ile sıfırlar', () => {
    const manager = new ViewOnceKeyManager({ sessionTtlMs: 0 });
    const bufA = stringToSensitiveBuffer('AnahtarBir_1234567890');
    const bufB = stringToSensitiveBuffer('AnahtarIki_9876543210');

    const idA = manager.createSession(bufA);
    const idB = manager.createSession(bufB);
    expect(manager.activeSessionCount).toBe(2);

    const destroyed = manager.destroyAll();
    expect(destroyed).toBe(2);
    expect(manager.activeSessionCount).toBe(0);
    expect(bufA.every((byte) => byte === 0)).toBe(true);
    expect(bufB.every((byte) => byte === 0)).toBe(true);
    expect(manager.getSessionState(idA)).toBe('DESTROYED');
    expect(manager.getSessionState(idB)).toBe('DESTROYED');
  });

  it('zaman aşımı (TTL) dolduğunda oturumu otomatik olarak zeroize edip yok eder', () => {
    vi.useFakeTimers();
    const manager = new ViewOnceKeyManager({ sessionTtlMs: 5_000 });
    const keyBuf = stringToSensitiveBuffer('GeciciAnahtar_1234567');
    const sessionId = manager.createSession(keyBuf);

    vi.advanceTimersByTime(4_999);
    expect(manager.activeSessionCount).toBe(1);

    vi.advanceTimersByTime(1);
    expect(manager.activeSessionCount).toBe(0);
    expect(keyBuf.every((byte) => byte === 0)).toBe(true);
    expectErrorCode(() => manager.consumeOnce(sessionId), 'KEY_ALREADY_CONSUMED');
  });

  it('boş anahtar ve bilinmeyen oturum kimliğini reddeder', () => {
    const manager = new ViewOnceKeyManager({ sessionTtlMs: 0 });
    expectErrorCode(
      () => manager.createSession(Buffer.alloc(0)),
      'INVALID_KEY_POLICY',
    );
    expectErrorCode(
      () => manager.consumeOnce('0'.repeat(32)),
      'KEY_SESSION_NOT_FOUND',
    );
    expectErrorCode(
      () => manager.readForClipboard('0'.repeat(32)),
      'KEY_SESSION_NOT_FOUND',
    );
  });
});

describe('Faz 3 — fileHandler doğrulama, path traversal ve atomik yazma testleri', () => {
  let tempDir: string | null = null;

  afterEach(async () => {
    if (tempDir !== null) {
      await fs.rm(tempDir, { recursive: true, force: true });
      tempDir = null;
    }
  });

  it('desteklenen 7 belge uzantısını MIME türleriyle kabul eder, çalıştırılabilirleri reddeder', () => {
    for (const ext of SUPPORTED_DOCUMENT_EXTENSIONS) {
      const meta = validateDocumentExtension(`rapor${ext.toUpperCase()}`);
      expect(meta.ext).toBe(ext);
      expect(meta.mimeType).toBe(DOCUMENT_MIME_TYPES[ext]);
    }

    const blocked = [
      'virus.exe',
      'script.bat',
      'hack.ps1',
      'run.sh',
      'installer.msi',
      'lib.dll',
      'payload.js',
      'archive.zip',
      'unknown.bin',
    ];
    for (const name of blocked) {
      expectErrorCode(
        () => validateDocumentExtension(name),
        'UNSUPPORTED_FILE_TYPE',
      );
    }

    expect(validateKdocExtension('belge.kdoc')).toBe('.kdoc');
    expectErrorCode(() => validateKdocExtension('belge.pdf'), 'UNSUPPORTED_FILE_TYPE');
  });

  it('dosya boyutu sınırlarını (> 0 ve <= 100 MiB) doğrular', () => {
    expectErrorCode(() => validateFileSize(0), 'EMPTY_FILE');
    expectErrorCode(
      () => validateFileSize(MAX_DOCUMENT_SIZE_BYTES + 1),
      'FILE_TOO_LARGE',
    );
    expect(() => validateFileSize(1)).not.toThrow();
    expect(() => validateFileSize(MAX_DOCUMENT_SIZE_BYTES)).not.toThrow();
  });

  it('magic bytes ve UTF-8 metin içerik doğrulamasını uygular', () => {
    // Geçerli örnekler
    expect(() =>
      validateDocumentContent('.pdf', Buffer.from('%PDF-1.7\n1 0 obj', 'ascii')),
    ).not.toThrow();
    expect(() =>
      validateDocumentContent(
        '.docx',
        Buffer.from([0x50, 0x4b, 0x03, 0x04, 0x14, 0x00]),
      ),
    ).not.toThrow();
    expect(() =>
      validateDocumentContent(
        '.doc',
        Buffer.from([0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1, 0x00]),
      ),
    ).not.toThrow();
    expect(() =>
      validateDocumentContent('.rtf', Buffer.from('{\\rtf1\\ansi Merhaba}', 'ascii')),
    ).not.toThrow();
    expect(() =>
      validateDocumentContent('.txt', Buffer.from('Türkçe UTF-8 metin içeriği', 'utf8')),
    ).not.toThrow();
    expect(() =>
      validateDocumentContent('.md', Buffer.from('# Başlık\n\nParagraf', 'utf8')),
    ).not.toThrow();
    expect(() =>
      validateDocumentContent('.csv', Buffer.from('ad,deger\nA,1\n', 'utf8')),
    ).not.toThrow();
    expect(() =>
      validateKdocMagicBytes(Buffer.from('KDOC\x00\x01', 'binary')),
    ).not.toThrow();

    // Sahte / bozuk içerikler reddedilmeli
    expectErrorCode(
      () => validateDocumentContent('.pdf', Buffer.from('MZ\x90\x00fake-exe', 'binary')),
      'UNSUPPORTED_FILE_TYPE',
    );
    expectErrorCode(
      () => validateDocumentContent('.docx', Buffer.from('not-a-zip-file', 'utf8')),
      'UNSUPPORTED_FILE_TYPE',
    );
    expectErrorCode(
      () => validateDocumentContent('.txt', Buffer.from([0x41, 0x00, 0x42])),
      'UNSUPPORTED_FILE_TYPE',
    );
    expectErrorCode(
      () => validateDocumentContent('.txt', Buffer.from([0xff, 0xfe, 0x80, 0x81])),
      'UNSUPPORTED_FILE_TYPE',
    );
    expectErrorCode(
      () => validateKdocMagicBytes(Buffer.from('NOPE1234', 'ascii')),
      'INVALID_FORMAT',
    );
  });

  it('sanitizeOutputFileName path traversal, kontrol karakterleri ve Windows cihaz adlarını temizler', () => {
    expect(sanitizeOutputFileName('../../evil.pdf')).toBe('evil.pdf');
    expect(sanitizeOutputFileName('C:\\Windows\\System32\\x.txt')).toBe('x.txt');
    expect(sanitizeOutputFileName('/etc/passwd')).toBe('passwd');
    expect(sanitizeOutputFileName('rapor\0gizli\x07.pdf')).toBe('raporgizli.pdf');
    expect(sanitizeOutputFileName('a<b>c:d"e|f?g*h.txt')).toBe('a_b_c_d_e_f_g_h.txt');
    expect(sanitizeOutputFileName('...')).toBe('belge');

    // Windows yasaklı cihaz adları
    const reservedNames = [
      'CON',
      'PRN.txt',
      'AUX.pdf',
      'NUL.docx',
      'com1.csv',
      'COM9.md',
      'LPT1.rtf',
      'lpt9',
    ];
    for (const reserved of reservedNames) {
      const sanitized = sanitizeOutputFileName(reserved);
      expect(sanitized.startsWith('doc_')).toBe(true);
    }
  });

  it('resolveSafeOutputPath dizin kaçışlarını (path traversal) engeller', () => {
    const baseDir = path.resolve(os.tmpdir(), 'kilitdoc-safe-target');
    const valid = resolveSafeOutputPath(baseDir, 'rapor.pdf');
    expect(valid).toBe(path.join(baseDir, 'rapor.pdf'));

    const maliciousNames = [
      '../escape.pdf',
      '..\\escape.pdf',
      'sub/file.pdf',
      'sub\\file.pdf',
      '..',
      '.',
      'bad\0name.pdf',
    ];
    for (const bad of maliciousNames) {
      expectErrorCode(
        () => resolveSafeOutputPath(baseDir, bad),
        'INVALID_FILE_PATH',
      );
    }
  });

  it('anonim dış dosya adı belge_<6-hex>.kdoc formatında CSPRNG ile üretilir', () => {
    const generated = new Set<string>();
    for (let i = 0; i < 16; i += 1) {
      const name = generateAnonymousKdocFileName();
      expect(name).toMatch(/^belge_[0-9a-f]{6}\.kdoc$/);
      generated.add(name);
    }
    expect(generated.size).toBeGreaterThan(10);

    expect(buildDefaultKdocFileName('gizli_sozlesme.pdf', false)).toBe(
      'gizli_sozlesme.kdoc',
    );
    expect(buildDefaultKdocFileName('gizli_sozlesme.pdf', true)).toMatch(
      /^belge_[0-9a-f]{6}\.kdoc$/,
    );
  });

  it('writeFileAtomic başarıyla yazar ve hata durumunda geçici .tmp artığını temizler', async () => {
    tempDir = await fs.mkdtemp(path.join(os.tmpdir(), 'kilitdoc-atomic-'));
    const targetFile = path.join(tempDir, 'cikti.kdoc');
    const payload = Buffer.from('KDOC-atomic-test-payload', 'utf8');

    await writeFileAtomic(targetFile, payload);
    const written = await fs.readFile(targetFile);
    expect(written.equals(payload)).toBe(true);

    const filesAfterSuccess = await fs.readdir(tempDir);
    expect(filesAfterSuccess).toEqual(['cikti.kdoc']);

    // Hata senaryosu: hedef bir dizin olduğunda erken güvenlik kontrolü reddetmeli ve .tmp artığı olmamalı
    const blockingDir = path.join(tempDir, 'mevcut-dizin');
    await fs.mkdir(blockingDir);

    await expectAsyncErrorCode(
      () => writeFileAtomic(blockingDir, payload),
      'INVALID_FILE_PATH',
    );

    const filesAfterFailure = await fs.readdir(tempDir);
    expect(filesAfterFailure.some((name) => name.includes('.tmp-'))).toBe(false);
  });

  it('readValidatedDocumentFile boş ve sahte içerikli dosyaları reddeder', async () => {
    tempDir = await fs.mkdtemp(path.join(os.tmpdir(), 'kilitdoc-read-'));
    const emptyTxt = path.join(tempDir, 'bos.txt');
    await fs.writeFile(emptyTxt, Buffer.alloc(0));
    await expectAsyncErrorCode(
      () => readValidatedDocumentFile(emptyTxt),
      'EMPTY_FILE',
    );

    const fakePdf = path.join(tempDir, 'sahte.pdf');
    await fs.writeFile(fakePdf, 'bu bir pdf degil', 'utf8');
    await expectAsyncErrorCode(
      () => readValidatedDocumentFile(fakePdf),
      'UNSUPPORTED_FILE_TYPE',
    );
  });
});

describe('Faz 3 — ClipboardGuard 30 sn otomatik temizleme ve güvenlik testleri', () => {
  afterEach(() => {
    vi.useRealTimers();
  });

  function createFakeClipboard(initial = '') {
    let text = initial;
    let clearCalls = 0;
    const adapter: ClipboardAdapter = {
      readText: () => text,
      writeText: (value: string) => {
        text = value;
      },
      clear: () => {
        text = '';
        clearCalls += 1;
      },
    };
    return {
      adapter,
      getText: () => text,
      setText: (value: string) => {
        text = value;
      },
      getClearCalls: () => clearCalls,
    };
  }

  it('30 saniye sonra panodaki metin hâlâ gizli anahtarla eşleşiyorsa panoyu "" ile temizler', async () => {
    vi.useFakeTimers();
    const fake = createFakeClipboard();
    const onAutoCleared = vi.fn();
    const guard = new ClipboardGuard(fake.adapter, { onAutoCleared });
    const secret = 'TekSeferlikAnahtar_99!';

    const result = await guard.copySensitive(secret, 30);
    expect(result.autoClearSeconds).toBe(30);
    expect(fake.getText()).toBe(secret);
    expect(guard.isArmed).toBe(true);

    await vi.advanceTimersByTimeAsync(29_000);
    expect(fake.getText()).toBe(secret);
    expect(onAutoCleared).not.toHaveBeenCalled();

    await vi.advanceTimersByTimeAsync(1_000);
    expect(fake.getText()).toBe('');
    expect(fake.getClearCalls()).toBe(1);
    expect(onAutoCleared).toHaveBeenCalledTimes(1);
    expect(guard.isArmed).toBe(false);
  });

  it('kullanıcı süre dolmadan başka metin kopyaladıysa panodaki yeni metne dokunmaz', async () => {
    vi.useFakeTimers();
    const fake = createFakeClipboard();
    const onAutoCleared = vi.fn();
    const guard = new ClipboardGuard(fake.adapter, { onAutoCleared });

    await guard.copySensitive('GizliAnahtar_ABCDEF12', 30);
    fake.setText('Kullanicinin yeni kopyaladigi normal metin');

    await vi.advanceTimersByTimeAsync(30_000);
    expect(fake.getText()).toBe('Kullanicinin yeni kopyaladigi normal metin');
    expect(fake.getClearCalls()).toBe(0);
    expect(onAutoCleared).not.toHaveBeenCalled();
  });

  it('clearNow() eşleşen gizli panoyu anında temizler ve zamanlayıcıyı iptal eder', async () => {
    vi.useFakeTimers();
    const fake = createFakeClipboard();
    const onAutoCleared = vi.fn();
    const guard = new ClipboardGuard(fake.adapter, { onAutoCleared });

    await guard.copySensitive('AnindaSilinecekAnahtar1', 30);
    const cleared = await guard.clearNow();
    expect(cleared).toBe(true);
    expect(fake.getText()).toBe('');
    expect(guard.isArmed).toBe(false);

    // Kullanıcı sonradan yeni metin kopyalarsa iptal edilmiş zamanlayıcı ona dokunmamalı
    fake.setText('Sonradan kopyalanan metin');
    await vi.advanceTimersByTimeAsync(35_000);
    expect(fake.getText()).toBe('Sonradan kopyalanan metin');
    expect(onAutoCleared).not.toHaveBeenCalled();
  });

  it('async pano adaptörüyle (Electron 45.7.0 uyumlu) sorunsuz çalışır ve geçersiz TTL değerlerini reddeder', async () => {
    vi.useFakeTimers();
    let stored = '';
    const asyncAdapter: ClipboardAdapter = {
      readText: async () => stored,
      writeText: async (value: string) => {
        stored = value;
      },
      clear: () => {
        stored = '';
      },
    };
    const guard = new ClipboardGuard(asyncAdapter);

    await expectAsyncErrorCode(
      () => guard.copySensitive('TestAnahtar_12345678', 3),
      'INVALID_IPC_PAYLOAD',
    );
    await expectAsyncErrorCode(
      () => guard.copySensitive('TestAnahtar_12345678', 301),
      'INVALID_IPC_PAYLOAD',
    );

    await guard.copySensitive('AsyncAnahtar_12345678', 10);
    expect(stored).toBe('AsyncAnahtar_12345678');

    await vi.advanceTimersByTimeAsync(10_000);
    expect(stored).toBe('');
  });
});

describe('Faz 3 — IPC şema doğrulama ve uçtan uca işleyici testleri', () => {
  let tempDir: string | null = null;

  afterEach(async () => {
    if (tempDir !== null) {
      await fs.rm(tempDir, { recursive: true, force: true });
      tempDir = null;
    }
  });

  it('geçersiz keyLength, bilinmeyen alphabetProfile, yetkisiz uzantı ve eksik parametreleri reddeder', () => {
    // Geçersiz keyLength: 12 ve 64
    expectErrorCode(
      () =>
        validateEncryptFileRequest({
          inputPath: 'C:\\belgeler\\sozlesme.pdf',
          keyLength: 12,
          alphabetProfile: 'readable-safe',
          anonymousOutputName: false,
        }),
      'INVALID_KEY_POLICY',
    );
    expectErrorCode(
      () =>
        validateEncryptFileRequest({
          inputPath: 'C:\\belgeler\\sozlesme.pdf',
          keyLength: 64,
          alphabetProfile: 'readable-safe',
          anonymousOutputName: false,
        }),
      'INVALID_KEY_POLICY',
    );

    // Bilinmeyen alphabetProfile
    expectErrorCode(
      () =>
        validateEncryptFileRequest({
          inputPath: 'C:\\belgeler\\sozlesme.pdf',
          keyLength: 20,
          alphabetProfile: 'weak-digits-only',
          anonymousOutputName: false,
        }),
      'INVALID_KEY_POLICY',
    );

    // Yetkisiz çalıştırılabilir uzantı
    expectErrorCode(
      () =>
        validateEncryptFileRequest({
          inputPath: 'C:\\belgeler\\script.ps1',
          keyLength: 20,
          alphabetProfile: 'readable-safe',
          anonymousOutputName: false,
        }),
      'UNSUPPORTED_FILE_TYPE',
    );

    // Yanlış tip anonymousOutputName
    expectErrorCode(
      () =>
        validateEncryptFileRequest({
          inputPath: 'C:\\belgeler\\sozlesme.pdf',
          keyLength: 20,
          alphabetProfile: 'readable-safe',
          anonymousOutputName: 'evet',
        }),
      'INVALID_IPC_PAYLOAD',
    );

    // Decrypt doğrulama
    expectErrorCode(
      () =>
        validateDecryptFileRequest({
          inputPath: 'C:\\belgeler\\sozlesme.pdf',
          accessKey: '1234567890123456',
        }),
      'UNSUPPORTED_FILE_TYPE',
    );
    expectErrorCode(
      () =>
        validateDecryptFileRequest({
          inputPath: 'C:\\belgeler\\sozlesme.kdoc',
          accessKey: '',
        }),
      'INVALID_KEY_POLICY',
    );

    // Diğer kanal doğrulamaları
    expectErrorCode(
      () => validateSelectFileRequest({ mode: 'delete' }),
      'INVALID_IPC_PAYLOAD',
    );
    expectErrorCode(
      () => validateCopyKeyRequest({ sessionId: 'short-id' }),
      'INVALID_IPC_PAYLOAD',
    );
    expectErrorCode(
      () =>
        validateCopyKeyRequest({
          sessionId: 'a'.repeat(32),
          autoClearSeconds: 1,
        }),
      'INVALID_IPC_PAYLOAD',
    );
    expectErrorCode(
      () => validateConfirmKeyViewedRequest({ sessionId: 'Z'.repeat(32) }),
      'INVALID_IPC_PAYLOAD',
    );

    // Güvenilir gönderici kontrolü
    expectErrorCode(
      () => assertTrustedIpcSender('https://evil.example/app', null),
      'UNAUTHORIZED_IPC',
    );
    expect(() =>
      assertTrustedIpcSender('file:///C:/app/dist/ui/index.html', null),
    ).not.toThrow();

    // Oracle-safe hata biçimlendirme
    const err = formatSafeIpcError(new Error('raw internal stack detail'), 'general');
    expect(err.message).not.toContain('raw internal stack detail');
  });

  it('registerIpcHandlers üzerinden şifrele -> kopyala -> onayla -> çöz uçtan uca güvenli akışı tamamlar', async () => {
    tempDir = await fs.mkdtemp(path.join(os.tmpdir(), 'kilitdoc-ipc-e2e-'));
    const sourceTxtPath = path.join(tempDir, 'gizli-not.txt');
    const encryptedKdocPath = path.join(tempDir, 'gizli-not.kdoc');
    const restoredTxtPath = path.join(tempDir, 'geri-yuklenen.txt');
    const originalText = 'KilitDoc Faz 3 uçtan uca şifreleme doğrulama metni — 2026';
    await fs.writeFile(sourceTxtPath, originalText, 'utf8');

    const handlers = new Map<
      string,
      (event: IpcMainInvokeEvent, ...args: unknown[]) => unknown
    >();
    const progressEvents: OperationProgress[] = [];
    let clipboardContent = '';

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

    let saveCallCount = 0;
    const mockDialog = {
      showOpenDialog: async () => ({
        canceled: false,
        filePaths: [sourceTxtPath],
      }),
      showSaveDialog: async () => {
        saveCallCount += 1;
        return {
          canceled: false,
          filePath: saveCallCount === 1 ? encryptedKdocPath : restoredTxtPath,
        };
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
      app: { getVersion: () => '0.2.0' },
      devOrigin: null,
      viewOnceManager,
      clipboardGuard,
    });

    const trustedEvent = {
      senderFrame: { url: 'file:///C:/app/dist/ui/index.html' },
      sender: {
        isDestroyed: () => false,
        send: (channel: string, payload: OperationProgress) => {
          if (channel === IPC_CHANNELS.PROGRESS) {
            progressEvents.push(payload);
          }
        },
      },
    } as unknown as IpcMainInvokeEvent;

    // 1) Şifreleme
    const encryptHandler = handlers.get(IPC_CHANNELS.ENCRYPT_FILE);
    expect(encryptHandler).toBeDefined();
    const encryptResult = (await encryptHandler!(trustedEvent, {
      inputPath: sourceTxtPath,
      keyLength: 20,
      alphabetProfile: 'readable-safe',
      anonymousOutputName: false,
      operationId: 'op-enc-1',
    })) as EncryptFileResult;

    expect(encryptResult.canceled).toBe(false);
    if (encryptResult.canceled) {
      throw new Error('Beklenmeyen iptal');
    }
    expect(encryptResult.oneTimeKey).toHaveLength(20);
    expect(encryptResult.outputPath).toBe(encryptedKdocPath);
    expect(
      progressEvents.filter((e) => e.operationId === 'op-enc-1').map((e) => e.stage),
    ).toEqual(['reading', 'deriving-key', 'encrypting', 'writing', 'done']);

    // 2) Kopyalama (anahtar ana süreç içi oturumdan panoya yazılır, renderer'a dönmez)
    const copyHandler = handlers.get(IPC_CHANNELS.COPY_KEY);
    const copyResult = await copyHandler!(trustedEvent, {
      sessionId: encryptResult.sessionId,
      autoClearSeconds: 30,
    });
    expect(copyResult).toMatchObject({ copied: true, autoClearSeconds: 30 });
    expect(clipboardContent).toBe(encryptResult.oneTimeKey);

    // 3) Görüntüleme onayı -> oturum bellekten kalıcı silinir, tekrar kopyalama reddedilir
    const confirmHandler = handlers.get(IPC_CHANNELS.CONFIRM_KEY_VIEWED);
    const confirmResult = await confirmHandler!(trustedEvent, {
      sessionId: encryptResult.sessionId,
    });
    expect(confirmResult).toEqual({ destroyed: true });
    await expect(
      copyHandler!(trustedEvent, { sessionId: encryptResult.sessionId }),
    ).rejects.toThrow(/KEY_ALREADY_CONSUMED/);

    // 4) Pano anında temizleme
    const clearClipboardHandler = handlers.get(IPC_CHANNELS.CLEAR_CLIPBOARD);
    const clearResult = await clearClipboardHandler!(trustedEvent);
    expect(clearResult).toEqual({ cleared: true });
    expect(clipboardContent).toBe('');

    // 5) Yanlış anahtarla çözme denemesi -> reddedilir ve hedefe dosya yazılmaz
    const decryptHandler = handlers.get(IPC_CHANNELS.DECRYPT_FILE);
    await expect(
      decryptHandler!(trustedEvent, {
        inputPath: encryptedKdocPath,
        accessKey: 'YanlisAnahtar_0000000',
        operationId: 'op-dec-fail',
      }),
    ).rejects.toThrow(/AUTH_FAILED/);
    await expect(fs.access(restoredTxtPath)).rejects.toThrow();

    // 6) Doğru anahtarla çözme -> orijinal metin bayt-bayt geri gelir
    const decryptResult = (await decryptHandler!(trustedEvent, {
      inputPath: encryptedKdocPath,
      accessKey: encryptResult.oneTimeKey,
      operationId: 'op-dec-ok',
    })) as DecryptFileResult;

    expect(decryptResult.canceled).toBe(false);
    if (decryptResult.canceled) {
      throw new Error('Beklenmeyen iptal');
    }
    expect(decryptResult.outputPath).toBe(restoredTxtPath);
    const restoredContent = await fs.readFile(restoredTxtPath, 'utf8');
    expect(restoredContent).toBe(originalText);
  });
});
