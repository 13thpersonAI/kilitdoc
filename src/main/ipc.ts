import crypto from 'node:crypto';
import path from 'node:path';
import type {
  BrowserWindow,
  Dialog,
  IpcMain,
  IpcMainInvokeEvent,
} from 'electron';
import {
  buildDefaultKdocFileName,
  generateAccessKey,
  getAlphabetProfile,
  inspectSelectableFile,
  isKilitDocError,
  KDOC_EXTENSION,
  KDOC_HTML_EXTENSION,
  KilitDocError,
  openKdoc,
  packageToOfflineHtml,
  readValidatedDocumentFile,
  readValidatedKdocFile,
  resolveSafeOutputPath,
  sanitizeOutputFileName,
  sealKdoc,
  stringToSensitiveBuffer,
  SUPPORTED_DOCUMENT_EXTENSIONS,
  validateDocumentExtension,
  validateKdocExtension,
  validateKeyLength,
  ViewOnceKeyManager,
  writeFileAtomic,
  zeroize,
  type AlphabetProfileId,
  type KilitDocErrorCode,
} from '../core/index.js';
import {
  IPC_CHANNELS,
  type AppRuntimeInfo,
  type ClearClipboardResult,
  type ConfirmKeyViewedRequest,
  type ConfirmKeyViewedResult,
  type CopyKeyRequest,
  type CopyKeyResult,
  type DecryptFileRequest,
  type DecryptFileResult,
  type EncryptFileRequest,
  type EncryptFileResult,
  type EncryptOutputFormat,
  type OperationProgress,
  type OperationStage,
  type SelectFileMode,
  type SelectFileRequest,
  type SelectFileResult,
} from '../shared/ipc-types.js';
import {
  ClipboardGuard,
  validateAutoClearSeconds,
} from './clipboardGuard.js';
import { isTrustedSenderUrl } from './security.js';

const MAX_FILE_PATH_LENGTH = 4096;
const MAX_ACCESS_KEY_INPUT_LENGTH = 256;
const SESSION_ID_REGEX = /^[0-9a-f]{32}$/;
const OPERATION_ID_REGEX = /^[a-zA-Z0-9_-]{1,128}$/;

export interface IpcAppInfoProvider {
  getVersion(): string;
}

export interface RegisterIpcHandlersDeps {
  readonly ipcMain: Pick<IpcMain, 'handle' | 'removeHandler'>;
  readonly dialog: Pick<Dialog, 'showOpenDialog' | 'showSaveDialog'>;
  readonly app: IpcAppInfoProvider;
  readonly devOrigin: string | null;
  readonly viewOnceManager: ViewOnceKeyManager;
  readonly clipboardGuard: ClipboardGuard;
  readonly getMainWindow?: () => BrowserWindow | null;
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function validateOptionalOperationId(raw: unknown): string | undefined {
  if (raw === undefined) {
    return undefined;
  }
  if (typeof raw !== 'string' || !OPERATION_ID_REGEX.test(raw)) {
    throw new KilitDocError(
      'INVALID_IPC_PAYLOAD',
      'Geçersiz işlem kimliği (operationId) biçimi.',
    );
  }
  return raw;
}

function validateRawFilePath(raw: unknown): string {
  if (
    typeof raw !== 'string' ||
    raw.trim().length === 0 ||
    raw.length > MAX_FILE_PATH_LENGTH ||
    raw.includes('\0')
  ) {
    throw new KilitDocError(
      'INVALID_FILE_PATH',
      'Geçersiz dosya yolu parametresi.',
    );
  }
  return raw;
}

function validateSessionId(raw: unknown): string {
  if (typeof raw !== 'string' || !SESSION_ID_REGEX.test(raw)) {
    throw new KilitDocError(
      'INVALID_IPC_PAYLOAD',
      'Geçersiz tek seferlik anahtar oturum kimliği.',
    );
  }
  return raw;
}

/**
 * `kilitdoc:select-file` girdi şeması doğrulayıcısı.
 */
export function validateSelectFileRequest(raw: unknown): SelectFileRequest {
  if (!isPlainObject(raw)) {
    throw new KilitDocError(
      'INVALID_IPC_PAYLOAD',
      'Dosya seçim isteği geçersiz.',
    );
  }

  const mode = raw['mode'];
  if (mode !== 'encrypt' && mode !== 'decrypt') {
    throw new KilitDocError(
      'INVALID_IPC_PAYLOAD',
      'Dosya seçim modu yalnızca "encrypt" veya "decrypt" olabilir.',
    );
  }

  return { mode };
}

/**
 * `kilitdoc:encrypt-file` girdi şeması doğrulayıcısı.
 * Uzunluk politikası, alfabe profili ve izinli belge uzantısı ana süreçte zorunlu doğrulanır.
 */
export function validateEncryptFileRequest(raw: unknown): EncryptFileRequest {
  if (!isPlainObject(raw)) {
    throw new KilitDocError(
      'INVALID_IPC_PAYLOAD',
      'Şifreleme isteği geçersiz.',
    );
  }

  const inputPath = validateRawFilePath(raw['inputPath']);
  validateDocumentExtension(inputPath);

  const keyLength = raw['keyLength'];
  if (typeof keyLength !== 'number') {
    throw new KilitDocError(
      'INVALID_KEY_POLICY',
      'Anahtar uzunluğu sayısal bir değer olmalıdır.',
    );
  }
  validateKeyLength(keyLength);

  const rawProfile = raw['alphabetProfile'];
  if (typeof rawProfile !== 'string') {
    throw new KilitDocError(
      'INVALID_KEY_POLICY',
      'Alfabe profili geçerli bir metin değeri olmalıdır.',
    );
  }
  const profile = getAlphabetProfile(rawProfile as AlphabetProfileId);

  const anonymousOutputName = raw['anonymousOutputName'];
  if (typeof anonymousOutputName !== 'boolean') {
    throw new KilitDocError(
      'INVALID_IPC_PAYLOAD',
      'Anonim çıktı dosya adı seçeneği mantıksal (boolean) değer olmalıdır.',
    );
  }

  const rawOutputFormat = raw['outputFormat'];
  let outputFormat: EncryptOutputFormat = 'kdoc';
  if (rawOutputFormat !== undefined) {
    if (rawOutputFormat !== 'kdoc' && rawOutputFormat !== 'kdoc-html') {
      throw new KilitDocError(
        'INVALID_IPC_PAYLOAD',
        'Çıktı formatı yalnızca "kdoc" veya "kdoc-html" olabilir.',
      );
    }
    outputFormat = rawOutputFormat;
  }

  const operationId = validateOptionalOperationId(raw['operationId']);

  if (operationId !== undefined) {
    return {
      inputPath,
      keyLength,
      alphabetProfile: profile.id,
      anonymousOutputName,
      outputFormat,
      operationId,
    };
  }

  return {
    inputPath,
    keyLength,
    alphabetProfile: profile.id,
    anonymousOutputName,
    outputFormat,
  };
}

/**
 * `kilitdoc:decrypt-file` girdi şeması doğrulayıcısı.
 */
export function validateDecryptFileRequest(raw: unknown): DecryptFileRequest {
  if (!isPlainObject(raw)) {
    throw new KilitDocError(
      'INVALID_IPC_PAYLOAD',
      'Şifre çözme isteği geçersiz.',
    );
  }

  const inputPath = validateRawFilePath(raw['inputPath']);
  validateKdocExtension(inputPath);

  const accessKey = raw['accessKey'];
  if (
    typeof accessKey !== 'string' ||
    accessKey.length === 0 ||
    accessKey.length > MAX_ACCESS_KEY_INPUT_LENGTH
  ) {
    throw new KilitDocError(
      'INVALID_KEY_POLICY',
      'Çözme işlemi için geçerli bir erişim anahtarı girilmelidir.',
    );
  }

  const operationId = validateOptionalOperationId(raw['operationId']);

  if (operationId !== undefined) {
    return {
      inputPath,
      accessKey,
      operationId,
    };
  }

  return {
    inputPath,
    accessKey,
  };
}

/**
 * `kilitdoc:copy-key` girdi şeması doğrulayıcısı.
 */
export function validateCopyKeyRequest(raw: unknown): CopyKeyRequest {
  if (!isPlainObject(raw)) {
    throw new KilitDocError(
      'INVALID_IPC_PAYLOAD',
      'Pano kopyalama isteği geçersiz.',
    );
  }

  const sessionId = validateSessionId(raw['sessionId']);
  const rawAutoClear = raw['autoClearSeconds'];

  if (rawAutoClear !== undefined) {
    if (typeof rawAutoClear !== 'number') {
      throw new KilitDocError(
        'INVALID_IPC_PAYLOAD',
        'Pano otomatik temizleme süresi sayı olmalıdır.',
      );
    }
    const autoClearSeconds = validateAutoClearSeconds(rawAutoClear);
    return { sessionId, autoClearSeconds };
  }

  return { sessionId };
}

/**
 * `kilitdoc:confirm-key-viewed` girdi şeması doğrulayıcısı.
 */
export function validateConfirmKeyViewedRequest(
  raw: unknown,
): ConfirmKeyViewedRequest {
  if (!isPlainObject(raw)) {
    throw new KilitDocError(
      'INVALID_IPC_PAYLOAD',
      'Anahtar görüntüleme onay isteği geçersiz.',
    );
  }

  const sessionId = validateSessionId(raw['sessionId']);
  return { sessionId };
}

/**
 * IPC gönderici çerçevesinin güvenilir yerel kaynak (`file://` veya geliştirme loopback)
 * olduğunu doğrular.
 */
export function assertTrustedIpcSender(
  senderUrl: string | undefined,
  devOrigin: string | null,
): void {
  if (!isTrustedSenderUrl(senderUrl ?? '', devOrigin)) {
    throw new KilitDocError(
      'UNAUTHORIZED_IPC',
      'Yetkisiz IPC çağrısı reddedildi.',
    );
  }
}

const DECRYPT_ORACLE_SAFE_CODES: ReadonlySet<KilitDocErrorCode> = new Set([
  'AUTH_FAILED',
  'CORRUPTED_CONTAINER',
  'INTEGRITY_MISMATCH',
]);

/**
 * Ana süreç hatalarını renderer'a dönmeden önce bilgi sızıntısına karşı temizler.
 * Asla anahtar, salt, dosya sistemi ayrıntısı veya yığın izi içermez.
 */
export function formatSafeIpcError(
  error: unknown,
  context: 'general' | 'decrypt' = 'general',
): Error {
  if (isKilitDocError(error)) {
    if (context === 'decrypt' && DECRYPT_ORACLE_SAFE_CODES.has(error.code)) {
      return new Error(
        '[AUTH_FAILED] Anahtar hatalı veya dosya bütünlüğü bozulmuş. Lütfen tek seferlik anahtarı ve .kdoc dosyasını kontrol edin.',
      );
    }
    return new Error(`[${error.code}] ${error.message}`);
  }

  return new Error(
    '[FILE_IO_ERROR] İşlem sırasında beklenmeyen bir hata oluştu. Lütfen tekrar deneyin.',
  );
}

function emitProgressSafe(
  event: IpcMainInvokeEvent,
  operationId: string,
  mode: SelectFileMode,
  stage: OperationStage,
  percent: number,
): void {
  try {
    if (!event.sender.isDestroyed()) {
      const payload: OperationProgress = {
        operationId,
        mode,
        stage,
        percent,
      };
      event.sender.send(IPC_CHANNELS.PROGRESS, payload);
    }
  } catch {
    // Pencere kapanıyorsa ilerleme bildirimi sessizce yok sayılır
  }
}

function ensureOutputExtensionOnPath(
  rawSavePath: string,
  outputFormat: EncryptOutputFormat,
): string {
  const dir = path.dirname(rawSavePath);
  const rawBase = path.basename(rawSavePath);

  if (outputFormat === 'kdoc-html') {
    const sanitized = sanitizeOutputFileName(rawBase, 'belge', '.html');
    const lower = sanitized.toLowerCase();
    let finalName: string;
    if (lower.endsWith(KDOC_HTML_EXTENSION)) {
      finalName = sanitized;
    } else if (lower.endsWith('.html')) {
      const stem = sanitized.slice(0, -'.html'.length);
      const cleanStem = stem.length > 0 ? stem : 'belge';
      finalName = cleanStem.toLowerCase().endsWith(KDOC_EXTENSION)
        ? `${cleanStem}.html`
        : `${cleanStem}${KDOC_HTML_EXTENSION}`;
    } else if (lower.endsWith(KDOC_EXTENSION)) {
      finalName = `${sanitized}.html`;
    } else {
      finalName = `${sanitized}${KDOC_HTML_EXTENSION}`;
    }
    return resolveSafeOutputPath(dir, finalName);
  }

  const sanitized = sanitizeOutputFileName(rawBase, 'belge', KDOC_EXTENSION);
  const finalName = sanitized.toLowerCase().endsWith(KDOC_EXTENSION)
    ? sanitized
    : `${sanitized}${KDOC_EXTENSION}`;
  return resolveSafeOutputPath(dir, finalName);
}

const ALL_INVOKE_CHANNELS = [
  IPC_CHANNELS.APP_GET_INFO,
  IPC_CHANNELS.SELECT_FILE,
  IPC_CHANNELS.ENCRYPT_FILE,
  IPC_CHANNELS.DECRYPT_FILE,
  IPC_CHANNELS.COPY_KEY,
  IPC_CHANNELS.CONFIRM_KEY_VIEWED,
  IPC_CHANNELS.CLEAR_CLIPBOARD,
] as const;

/**
 * Dar, çalışma zamanı şema doğrulamalı ve yalnızca `kilitdoc:*` önekli IPC işleyicilerini kaydeder.
 */
export function registerIpcHandlers(deps: RegisterIpcHandlersDeps): void {
  const {
    ipcMain,
    dialog,
    app,
    devOrigin,
    viewOnceManager,
    clipboardGuard,
    getMainWindow,
  } = deps;

  for (const channel of ALL_INVOKE_CHANNELS) {
    ipcMain.removeHandler(channel);
  }

  ipcMain.handle(
    IPC_CHANNELS.APP_GET_INFO,
    (event: IpcMainInvokeEvent): AppRuntimeInfo => {
      assertTrustedIpcSender(event.senderFrame?.url, devOrigin);
      return {
        appName: 'KilitDoc',
        version: app.getVersion(),
        offlineOnly: true,
        electronVersion: process.versions.electron ?? 'unknown',
        nodeVersion: process.versions.node,
        platform: process.platform,
        isDev: devOrigin !== null,
      };
    },
  );

  ipcMain.handle(
    IPC_CHANNELS.SELECT_FILE,
    async (
      event: IpcMainInvokeEvent,
      rawRequest: unknown,
    ): Promise<SelectFileResult> => {
      try {
        assertTrustedIpcSender(event.senderFrame?.url, devOrigin);
        const request = validateSelectFileRequest(rawRequest);

        const extensions =
          request.mode === 'encrypt'
            ? SUPPORTED_DOCUMENT_EXTENSIONS.map((ext) => ext.slice(1))
            : ['kdoc', 'html'];

        const filterName =
          request.mode === 'encrypt'
            ? 'Desteklenen Belgeler (PDF, DOCX, DOC, TXT, MD, RTF, CSV)'
            : 'KilitDoc Şifreli Paket (.kdoc, .kdoc.html)';

        const ownerWindow = getMainWindow?.() ?? undefined;
        const dialogOptions = {
          title:
            request.mode === 'encrypt'
              ? 'Şifrelenecek Belgeyi Seçin'
              : 'Çözülecek .kdoc veya .kdoc.html Paketini Seçin',
          properties: ['openFile'] as Array<'openFile'>,
          filters: [{ name: filterName, extensions }],
        };

        const openResult = ownerWindow
          ? await dialog.showOpenDialog(ownerWindow, dialogOptions)
          : await dialog.showOpenDialog(dialogOptions);

        const selectedPath = openResult.filePaths[0];
        if (openResult.canceled || !selectedPath) {
          return { canceled: true };
        }

        const inspected = await inspectSelectableFile(selectedPath, request.mode);
        return {
          canceled: false,
          filePath: inspected.filePath,
          name: inspected.name,
          size: inspected.size,
          ext: inspected.ext,
          mimeType: inspected.mimeType,
        };
      } catch (error: unknown) {
        throw formatSafeIpcError(error, 'general');
      }
    },
  );

  ipcMain.handle(
    IPC_CHANNELS.ENCRYPT_FILE,
    async (
      event: IpcMainInvokeEvent,
      rawRequest: unknown,
    ): Promise<EncryptFileResult> => {
      let documentBuffer: Buffer | null = null;
      let keyBuffer: Buffer | null = null;
      let keyOwnedByManager = false;

      try {
        assertTrustedIpcSender(event.senderFrame?.url, devOrigin);
        const request = validateEncryptFileRequest(rawRequest);
        const operationId =
          request.operationId ?? crypto.randomBytes(8).toString('hex');

        emitProgressSafe(event, operationId, 'encrypt', 'reading', 10);
        const document = await readValidatedDocumentFile(request.inputPath);
        documentBuffer = document.buffer;

        const outputFormat: EncryptOutputFormat = request.outputFormat ?? 'kdoc';
        const suggestedFileName = buildDefaultKdocFileName(
          document.name,
          request.anonymousOutputName,
          outputFormat,
        );
        const defaultPath = path.join(
          path.dirname(document.filePath),
          suggestedFileName,
        );

        const ownerWindow = getMainWindow?.() ?? undefined;
        const saveOptions =
          outputFormat === 'kdoc-html'
            ? {
                title: 'Çevrimdışı .kdoc.html Paketini Kaydet',
                defaultPath,
                filters: [
                  {
                    name: 'KilitDoc Çevrimdışı Paket (.kdoc.html)',
                    extensions: ['html'],
                  },
                ],
              }
            : {
                title: 'Şifreli .kdoc Kapsayıcısını Kaydet',
                defaultPath,
                filters: [
                  {
                    name: 'KilitDoc Şifreli Kapsayıcı (.kdoc)',
                    extensions: ['kdoc'],
                  },
                ],
              };

        const saveResult = ownerWindow
          ? await dialog.showSaveDialog(ownerWindow, saveOptions)
          : await dialog.showSaveDialog(saveOptions);

        if (saveResult.canceled || !saveResult.filePath) {
          return { canceled: true };
        }

        const outputPath = ensureOutputExtensionOnPath(
          saveResult.filePath,
          outputFormat,
        );

        emitProgressSafe(event, operationId, 'encrypt', 'deriving-key', 35);
        const generated = generateAccessKey({
          length: request.keyLength,
          profile: request.alphabetProfile,
        });
        keyBuffer = stringToSensitiveBuffer(generated.key);

        const sealed = await sealKdoc(
          document.buffer,
          {
            originalName: document.name,
            extension: document.ext,
            mimeType: document.mimeType,
          },
          keyBuffer,
        );

        emitProgressSafe(event, operationId, 'encrypt', 'encrypting', 70);
        emitProgressSafe(event, operationId, 'encrypt', 'writing', 85);

        let outputSize = sealed.container.byteLength;
        if (outputFormat === 'kdoc-html') {
          const offlineHtml = packageToOfflineHtml(
            sealed.container,
            request.anonymousOutputName
              ? {}
              : { documentLabel: document.name },
          );
          const htmlBuffer = Buffer.from(offlineHtml, 'utf8');
          outputSize = htmlBuffer.byteLength;
          try {
            await writeFileAtomic(outputPath, htmlBuffer);
          } finally {
            zeroize(htmlBuffer, sealed.container);
          }
        } else {
          try {
            await writeFileAtomic(outputPath, sealed.container);
          } finally {
            zeroize(sealed.container);
          }
        }

        const sessionId = viewOnceManager.createSession(keyBuffer);
        keyOwnedByManager = true;
        const oneTimeKey = viewOnceManager.consumeOnce(sessionId);

        emitProgressSafe(event, operationId, 'encrypt', 'done', 100);

        return {
          canceled: false,
          operationId,
          sessionId,
          oneTimeKey,
          entropyBits: generated.entropyBits,
          keyLength: generated.length,
          alphabetProfile: generated.profile,
          outputFormat,
          outputPath,
          outputFileName: path.basename(outputPath),
          outputSize,
          originalName: document.name,
          originalSize: document.size,
          sha256: sealed.metadata.sha256,
        };
      } catch (error: unknown) {
        if (!keyOwnedByManager) {
          zeroize(keyBuffer);
        }
        throw formatSafeIpcError(error, 'general');
      } finally {
        zeroize(documentBuffer);
      }
    },
  );

  ipcMain.handle(
    IPC_CHANNELS.DECRYPT_FILE,
    async (
      event: IpcMainInvokeEvent,
      rawRequest: unknown,
    ): Promise<DecryptFileResult> => {
      let keyBuffer: Buffer | null = null;
      let kdocBuffer: Buffer | null = null;
      let plaintextBuffer: Buffer | null = null;

      try {
        assertTrustedIpcSender(event.senderFrame?.url, devOrigin);
        const request = validateDecryptFileRequest(rawRequest);
        const operationId =
          request.operationId ?? crypto.randomBytes(8).toString('hex');

        keyBuffer = stringToSensitiveBuffer(request.accessKey);

        emitProgressSafe(event, operationId, 'decrypt', 'reading', 15);
        const kdocFile = await readValidatedKdocFile(request.inputPath);
        kdocBuffer = kdocFile.buffer;

        emitProgressSafe(event, operationId, 'decrypt', 'deriving-key', 40);
        const opened = await openKdoc(kdocFile.buffer, keyBuffer);
        plaintextBuffer = opened.plaintext;
        emitProgressSafe(event, operationId, 'decrypt', 'decrypting', 75);

        const fallbackExt =
          opened.metadata.extension.startsWith('.')
            ? opened.metadata.extension
            : '';
        const sanitizedOriginalName = sanitizeOutputFileName(
          opened.metadata.originalName,
          'cozulen-belge',
          fallbackExt,
        );
        const defaultSavePath = path.join(
          path.dirname(kdocFile.filePath),
          sanitizedOriginalName,
        );

        const ownerWindow = getMainWindow?.() ?? undefined;
        const saveOptions = {
          title: 'Çözülen Belgeyi Kaydet',
          defaultPath: defaultSavePath,
        };

        const saveResult = ownerWindow
          ? await dialog.showSaveDialog(ownerWindow, saveOptions)
          : await dialog.showSaveDialog(saveOptions);

        if (saveResult.canceled || !saveResult.filePath) {
          return { canceled: true };
        }

        const targetDir = path.dirname(saveResult.filePath);
        const sanitizedChosenName = sanitizeOutputFileName(
          path.basename(saveResult.filePath),
          'cozulen-belge',
          fallbackExt,
        );
        const safeOutputPath = resolveSafeOutputPath(
          targetDir,
          sanitizedChosenName,
        );

        emitProgressSafe(event, operationId, 'decrypt', 'writing', 90);
        await writeFileAtomic(safeOutputPath, opened.plaintext);
        emitProgressSafe(event, operationId, 'decrypt', 'done', 100);

        return {
          canceled: false,
          operationId,
          outputPath: safeOutputPath,
          outputFileName: path.basename(safeOutputPath),
          originalName: sanitizedOriginalName,
          size: opened.metadata.size,
          ext: opened.metadata.extension,
          mimeType: opened.metadata.mimeType,
          sha256: opened.metadata.sha256,
          createdAt: opened.metadata.createdAt,
        };
      } catch (error: unknown) {
        throw formatSafeIpcError(error, 'decrypt');
      } finally {
        zeroize(keyBuffer, kdocBuffer, plaintextBuffer);
      }
    },
  );

  ipcMain.handle(
    IPC_CHANNELS.COPY_KEY,
    async (
      event: IpcMainInvokeEvent,
      rawRequest: unknown,
    ): Promise<CopyKeyResult> => {
      try {
        assertTrustedIpcSender(event.senderFrame?.url, devOrigin);
        const request = validateCopyKeyRequest(rawRequest);
        const keyText = viewOnceManager.readForClipboard(request.sessionId);
        const copyResult = await clipboardGuard.copySensitive(
          keyText,
          request.autoClearSeconds,
        );
        return {
          copied: true,
          autoClearSeconds: copyResult.autoClearSeconds,
          expiresAt: copyResult.expiresAt,
        };
      } catch (error: unknown) {
        throw formatSafeIpcError(error, 'general');
      }
    },
  );

  ipcMain.handle(
    IPC_CHANNELS.CONFIRM_KEY_VIEWED,
    (
      event: IpcMainInvokeEvent,
      rawRequest: unknown,
    ): ConfirmKeyViewedResult => {
      try {
        assertTrustedIpcSender(event.senderFrame?.url, devOrigin);
        const request = validateConfirmKeyViewedRequest(rawRequest);
        const destroyed = viewOnceManager.confirmAndDestroy(request.sessionId);
        return { destroyed };
      } catch (error: unknown) {
        throw formatSafeIpcError(error, 'general');
      }
    },
  );

  ipcMain.handle(
    IPC_CHANNELS.CLEAR_CLIPBOARD,
    async (event: IpcMainInvokeEvent): Promise<ClearClipboardResult> => {
      try {
        assertTrustedIpcSender(event.senderFrame?.url, devOrigin);
        const cleared = await clipboardGuard.clearNow();
        return { cleared };
      } catch (error: unknown) {
        throw formatSafeIpcError(error, 'general');
      }
    },
  );
}
