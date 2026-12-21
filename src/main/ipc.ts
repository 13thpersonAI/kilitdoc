import crypto from 'node:crypto';
import fsSync from 'node:fs';
import fs from 'node:fs/promises';
import path from 'node:path';
import type {
  BrowserWindow,
  Dialog,
  IpcMain,
  IpcMainEvent,
  IpcMainInvokeEvent,
} from 'electron';
import {
  assertLocalSafeFilePath,
  buildDefaultKdocFileName,
  generateAccessKey,
  generateKeyfileBytes,
  getAlphabetProfile,
  inspectKdocContainer,
  inspectSelectableFile,
  isKilitDocError,
  KDOC_EXTENSION,
  KDOC_HTML_EXTENSION,
  KilitDocError,
  MAX_KEYFILE_SIZE_BYTES,
  openKdoc,
  packageToOfflineHtml,
  readKeyfileBytes,
  readValidatedDocumentFile,
  readValidatedKdocFile,
  resolveSafeOutputPath,
  runCryptoSelfTest,
  sanitizeDecryptedFileName,
  sanitizeOutputFileName,
  sealKdoc,
  stringToSensitiveBuffer,
  SUPPORTED_DOCUMENT_EXTENSIONS,
  validateDocumentExtension,
  validateFileSize,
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
  type ContentProtectionState,
  type CopyKeyRequest,
  type CopyKeyResult,
  type CryptoSelfTestReport,
  type DecryptFileRequest,
  type DecryptFileResult,
  type EncryptFileRequest,
  type EncryptFileResult,
  type EncryptOutputFormat,
  type GenerateKeyfileResult,
  type InspectKdocRequest,
  type InspectKdocResult,
  type IpcCipherMode,
  type IpcSecurityProfile,
  type OperationProgress,
  type OperationStage,
  type SelectFileMode,
  type SelectFileRequest,
  type SelectFileResult,
  type SelectKeyfileResult,
  type SetContentProtectionRequest,
} from '../shared/ipc-types.js';
import {
  ClipboardGuard,
  validateAutoClearSeconds,
} from './clipboardGuard.js';
import { RateLimiter } from './rateLimiter.js';
import { isTrustedSenderUrl } from './security.js';

const MAX_FILE_PATH_LENGTH = 4096;
const MAX_ACCESS_KEY_INPUT_LENGTH = 256;
const GENERATED_KEYFILE_BYTE_LENGTH = 64;
const SESSION_ID_REGEX = /^[0-9a-f]{32}$/;
const OPERATION_ID_REGEX = /^[a-zA-Z0-9_-]{1,128}$/;

export interface IpcAppInfoProvider {
  getVersion(): string;
}

export interface ContentProtectionController {
  getEnabled(): boolean;
  setEnabled(enabled: boolean): boolean;
}

const MAX_APPROVED_PATHS = 256;

function normalizeApprovedPathKey(filePath: string): string {
  const resolved = path.resolve(filePath);
  return process.platform === 'win32' ? resolved.toLowerCase() : resolved;
}

function isSameLocalPath(pathA: string, pathB: string): boolean {
  return normalizeApprovedPathKey(pathA) === normalizeApprovedPathKey(pathB);
}

/**
 * Yalnızca kullanıcının işletim sistemi dosya diyalogu veya gerçek sürükle-bırak
 * (`webUtils.getPathForFile`) ile onayladığı dosya yollarını saklayan kayıt defteri.
 */
export class ApprovedPathRegistry {
  private readonly paths = new Set<string>();

  public approve(filePath: string): void {
    assertLocalSafeFilePath(filePath);
    const key = normalizeApprovedPathKey(filePath);
    if (!this.paths.has(key) && this.paths.size >= MAX_APPROVED_PATHS) {
      const oldest = this.paths.values().next().value;
      if (oldest !== undefined) {
        this.paths.delete(oldest);
      }
    }
    this.paths.add(key);
  }

  public isApproved(filePath: string): boolean {
    const key = normalizeApprovedPathKey(filePath);
    return this.paths.has(key);
  }

  public assertApproved(filePath: string): void {
    if (!this.isApproved(filePath)) {
      throw new KilitDocError(
        'UNAUTHORIZED_IPC',
        'Bu dosya yolu kullanıcı tarafından seçilmediği için erişim reddedildi.',
      );
    }
  }

  public clear(): void {
    this.paths.clear();
  }
}

export interface RegisterIpcHandlersDeps {
  readonly ipcMain: Pick<IpcMain, 'handle' | 'removeHandler'> &
    Partial<Pick<IpcMain, 'on' | 'removeAllListeners'>>;
  readonly dialog: Pick<Dialog, 'showOpenDialog' | 'showSaveDialog'>;
  readonly app: IpcAppInfoProvider;
  readonly devOrigin: string | null;
  readonly allowedUiEntryUrl?: string | null;
  readonly enforceApprovedPaths?: boolean;
  readonly approvedPaths?: ApprovedPathRegistry;
  readonly viewOnceManager: ViewOnceKeyManager;
  readonly clipboardGuard: ClipboardGuard;
  readonly getMainWindow?: () => BrowserWindow | null;
  readonly rateLimiter?: RateLimiter;
  readonly contentProtection?: ContentProtectionController;
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    return false;
  }
  const proto = Object.getPrototypeOf(value) as unknown;
  return proto === Object.prototype || proto === null;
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
    raw.length > MAX_FILE_PATH_LENGTH
  ) {
    throw new KilitDocError(
      'INVALID_FILE_PATH',
      'Geçersiz dosya yolu parametresi.',
    );
  }
  assertLocalSafeFilePath(raw);
  return raw;
}

function validateOptionalFilePath(raw: unknown): string | undefined {
  if (raw === undefined) {
    return undefined;
  }
  return validateRawFilePath(raw);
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

function validateOptionalSecurityProfile(raw: unknown): IpcSecurityProfile {
  if (raw === undefined) {
    return 'standard';
  }
  if (raw !== 'standard' && raw !== 'high' && raw !== 'paranoid') {
    throw new KilitDocError(
      'INVALID_IPC_PAYLOAD',
      'Güvenlik profili yalnızca "standard", "high" veya "paranoid" olabilir.',
    );
  }
  return raw;
}

function validateOptionalCipherMode(raw: unknown): IpcCipherMode {
  if (raw === undefined) {
    return 'aes-256-gcm';
  }
  if (
    raw !== 'aes-256-gcm' &&
    raw !== 'cascade-aes-chacha' &&
    raw !== 'xchacha20-poly1305' &&
    raw !== 'cascade-aes-xchacha'
  ) {
    throw new KilitDocError(
      'INVALID_IPC_PAYLOAD',
      'Geçersiz şifreleme modu belirtildi.',
    );
  }
  return raw;
}

function validateOptionalEnablePadding(raw: unknown): boolean {
  if (raw === undefined) {
    return false;
  }
  if (typeof raw !== 'boolean') {
    throw new KilitDocError(
      'INVALID_IPC_PAYLOAD',
      'PADME boyut gizleme seçeneği mantıksal (boolean) değer olmalıdır.',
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
 * Uzunluk politikası, alfabe profili, v2.0 güvenlik seçenekleri ve izinli belge uzantısı
 * ana süreçte zorunlu doğrulanır.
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

  const securityProfile = validateOptionalSecurityProfile(
    raw['securityProfile'],
  );
  const cipherMode = validateOptionalCipherMode(raw['cipherMode']);
  const enablePadding = validateOptionalEnablePadding(raw['enablePadding']);
  const keyfilePath = validateOptionalFilePath(raw['keyfilePath']);
  const operationId = validateOptionalOperationId(raw['operationId']);

  if (
    outputFormat === 'kdoc-html' &&
    (cipherMode !== 'aes-256-gcm' ||
      enablePadding ||
      keyfilePath !== undefined)
  ) {
    throw new KilitDocError(
      'INVALID_IPC_PAYLOAD',
      '.kdoc.html sıfır-kurulum paketi yalnızca Standart AES-256-GCM modunu destekler (Argon2id güvenlik profilleri desteklenir); Çift Kaskad, Keyfile veya PADME için .kdoc seçiniz.',
    );
  }

  return {
    inputPath,
    keyLength,
    alphabetProfile: profile.id,
    anonymousOutputName,
    outputFormat,
    securityProfile,
    cipherMode,
    enablePadding,
    ...(operationId !== undefined ? { operationId } : {}),
    ...(keyfilePath !== undefined ? { keyfilePath } : {}),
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
  const keyfilePath = validateOptionalFilePath(raw['keyfilePath']);

  return {
    inputPath,
    accessKey,
    ...(operationId !== undefined ? { operationId } : {}),
    ...(keyfilePath !== undefined ? { keyfilePath } : {}),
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
 * `kilitdoc:inspect-kdoc` girdi şeması doğrulayıcısı.
 */
export function validateInspectKdocRequest(raw: unknown): InspectKdocRequest {
  if (!isPlainObject(raw)) {
    throw new KilitDocError(
      'INVALID_IPC_PAYLOAD',
      'Kapsayıcı inceleme isteği geçersiz.',
    );
  }

  const inputPath = validateRawFilePath(raw['inputPath']);
  validateKdocExtension(inputPath);
  return { inputPath };
}

/**
 * `kilitdoc:set-content-protection` girdi şeması doğrulayıcısı.
 */
export function validateSetContentProtectionRequest(
  raw: unknown,
): SetContentProtectionRequest {
  if (!isPlainObject(raw)) {
    throw new KilitDocError(
      'INVALID_IPC_PAYLOAD',
      'Ekran koruması ayar isteği geçersiz.',
    );
  }

  const enabled = raw['enabled'];
  if (typeof enabled !== 'boolean') {
    throw new KilitDocError(
      'INVALID_IPC_PAYLOAD',
      'Ekran koruması değeri mantıksal (boolean) olmalıdır.',
    );
  }

  return { enabled };
}

/**
 * IPC gönderici çerçevesinin güvenilir yerel kaynak (`file://` veya geliştirme loopback)
 * olduğunu doğrular.
 */
export function assertTrustedIpcSender(
  senderUrl: string | undefined,
  devOrigin: string | null,
  allowedUiEntryUrl?: string | null,
): void {
  if (!isTrustedSenderUrl(senderUrl ?? '', devOrigin, allowedUiEntryUrl)) {
    throw new KilitDocError(
      'UNAUTHORIZED_IPC',
      'Yetkisiz IPC çağrısı reddedildi.',
    );
  }
}

/**
 * IPC olayının yalnızca güvenilir ana çerçeveden (mainFrame) geldiğini doğrular;
 * alt çerçeve (subframe/iframe) kaynaklı çağrıları kesin olarak reddeder.
 */
export function assertTrustedIpcEvent(
  event: Pick<IpcMainInvokeEvent, 'senderFrame' | 'sender'>,
  devOrigin: string | null,
  allowedUiEntryUrl?: string | null,
): void {
  const mainFrame = (event.sender as { mainFrame?: unknown } | undefined)?.mainFrame;
  if (mainFrame !== undefined && event.senderFrame !== mainFrame) {
    throw new KilitDocError(
      'UNAUTHORIZED_IPC',
      'Alt çerçeveden (subframe) gelen yetkisiz IPC çağrısı reddedildi.',
    );
  }
  assertTrustedIpcSender(event.senderFrame?.url, devOrigin, allowedUiEntryUrl);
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
    if (error.code === 'KEYFILE_REQUIRED') {
      return new Error(
        '[KEYFILE_REQUIRED] Bu belge 2. Faktör Anahtar Dosyası (Keyfile) gerektiriyor. Lütfen ilgili anahtar dosyasını seçin.',
      );
    }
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

function createDefaultContentProtectionController(
  getMainWindow?: () => BrowserWindow | null,
): ContentProtectionController {
  let enabled = true;
  return {
    getEnabled: (): boolean => enabled,
    setEnabled: (nextEnabled: boolean): boolean => {
      enabled = nextEnabled;
      const win = getMainWindow?.();
      if (win && !win.isDestroyed()) {
        win.setContentProtection(nextEnabled);
      }
      return enabled;
    },
  };
}

const ALL_INVOKE_CHANNELS = [
  IPC_CHANNELS.APP_GET_INFO,
  IPC_CHANNELS.SELECT_FILE,
  IPC_CHANNELS.ENCRYPT_FILE,
  IPC_CHANNELS.DECRYPT_FILE,
  IPC_CHANNELS.COPY_KEY,
  IPC_CHANNELS.CONFIRM_KEY_VIEWED,
  IPC_CHANNELS.CLEAR_CLIPBOARD,
  IPC_CHANNELS.SELECT_KEYFILE,
  IPC_CHANNELS.GENERATE_KEYFILE,
  IPC_CHANNELS.INSPECT_KDOC,
  IPC_CHANNELS.RUN_SELF_TEST,
  IPC_CHANNELS.SET_CONTENT_PROTECTION,
  IPC_CHANNELS.GET_CONTENT_PROTECTION,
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
    allowedUiEntryUrl = null,
    enforceApprovedPaths = false,
    viewOnceManager,
    clipboardGuard,
    getMainWindow,
  } = deps;
  const approvedPaths = deps.approvedPaths ?? new ApprovedPathRegistry();
  const rateLimiter = deps.rateLimiter ?? new RateLimiter();
  const contentProtection =
    deps.contentProtection ??
    createDefaultContentProtectionController(getMainWindow);

  const assertEventSender = (
    event: Pick<IpcMainInvokeEvent, 'senderFrame' | 'sender'>,
  ): void => {
    assertTrustedIpcEvent(event, devOrigin, allowedUiEntryUrl);
  };

  for (const channel of ALL_INVOKE_CHANNELS) {
    ipcMain.removeHandler(channel);
  }

  if (typeof ipcMain.removeAllListeners === 'function') {
    ipcMain.removeAllListeners(IPC_CHANNELS.INTERNAL_REGISTER_DROPPED_FILE);
  }
  if (typeof ipcMain.on === 'function') {
    ipcMain.on(
      IPC_CHANNELS.INTERNAL_REGISTER_DROPPED_FILE,
      (event: IpcMainEvent, rawPath: unknown) => {
        try {
          assertEventSender(event);
          const validatedPath = validateRawFilePath(rawPath);
          const dropStats = fsSync.lstatSync(path.resolve(validatedPath));
          if (dropStats.isSymbolicLink() || !dropStats.isFile()) {
            event.returnValue = false;
            return;
          }
          approvedPaths.approve(validatedPath);
          event.returnValue = true;
        } catch {
          event.returnValue = false;
        }
      },
    );
  }

  ipcMain.handle(
    IPC_CHANNELS.APP_GET_INFO,
    (event: IpcMainInvokeEvent): AppRuntimeInfo => {
      assertEventSender(event);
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
        assertEventSender(event);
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
        approvedPaths.approve(inspected.filePath);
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
    IPC_CHANNELS.SELECT_KEYFILE,
    async (event: IpcMainInvokeEvent): Promise<SelectKeyfileResult> => {
      try {
        assertEventSender(event);

        const ownerWindow = getMainWindow?.() ?? undefined;
        const dialogOptions = {
          title: '2. Faktör Anahtar Dosyası (Keyfile) Seçin',
          properties: ['openFile'] as Array<'openFile'>,
          filters: [
            { name: 'KilitDoc Anahtar Dosyası (.kkey)', extensions: ['kkey'] },
            { name: 'Tüm Dosyalar', extensions: ['*'] },
          ],
        };

        const openResult = ownerWindow
          ? await dialog.showOpenDialog(ownerWindow, dialogOptions)
          : await dialog.showOpenDialog(dialogOptions);

        const selectedPath = openResult.filePaths[0];
        if (openResult.canceled || !selectedPath) {
          return { canceled: true };
        }

        const validatedPath = validateRawFilePath(selectedPath);
        const resolvedPath = path.resolve(validatedPath);

        let stats: Awaited<ReturnType<typeof fs.lstat>>;
        try {
          stats = await fs.lstat(resolvedPath);
        } catch {
          throw new KilitDocError(
            'FILE_IO_ERROR',
            'Seçilen anahtar dosyası okunamadı veya bulunamadı.',
          );
        }

        if (stats.isSymbolicLink()) {
          throw new KilitDocError(
            'INVALID_FILE_PATH',
            'Sembolik bağlantılar (symlink) güvenlik gereği anahtar dosyası olarak kabul edilmez.',
          );
        }

        if (!stats.isFile()) {
          throw new KilitDocError(
            'INVALID_FILE_PATH',
            'Seçilen anahtar dosyası düzenli bir dosya değil.',
          );
        }

        validateFileSize(stats.size, MAX_KEYFILE_SIZE_BYTES);
        approvedPaths.approve(resolvedPath);

        return {
          canceled: false,
          filePath: resolvedPath,
          name: path.basename(resolvedPath),
          size: stats.size,
        };
      } catch (error: unknown) {
        throw formatSafeIpcError(error, 'general');
      }
    },
  );

  ipcMain.handle(
    IPC_CHANNELS.GENERATE_KEYFILE,
    async (event: IpcMainInvokeEvent): Promise<GenerateKeyfileResult> => {
      let keyfileBuffer: Buffer | null = null;
      try {
        assertEventSender(event);

        const ownerWindow = getMainWindow?.() ?? undefined;
        const saveOptions = {
          title: 'Yeni 2. Faktör Anahtar Dosyası (.kkey) Oluştur',
          defaultPath: 'kilitdoc-anahtar.kkey',
          filters: [
            { name: 'KilitDoc Anahtar Dosyası (.kkey)', extensions: ['kkey'] },
            { name: 'Tüm Dosyalar', extensions: ['*'] },
          ],
        };

        const saveResult = ownerWindow
          ? await dialog.showSaveDialog(ownerWindow, saveOptions)
          : await dialog.showSaveDialog(saveOptions);

        if (saveResult.canceled || !saveResult.filePath) {
          return { canceled: true };
        }

        const validatedSavePath = validateRawFilePath(saveResult.filePath);
        const targetDir = path.dirname(validatedSavePath);
        const sanitizedName = sanitizeOutputFileName(
          path.basename(validatedSavePath),
          'kilitdoc-anahtar',
          '.kkey',
        );
        const safeOutputPath = resolveSafeOutputPath(targetDir, sanitizedName);

        keyfileBuffer = generateKeyfileBytes(GENERATED_KEYFILE_BYTE_LENGTH);
        const byteLength = keyfileBuffer.byteLength;
        await writeFileAtomic(safeOutputPath, keyfileBuffer);
        approvedPaths.approve(safeOutputPath);

        return {
          canceled: false,
          filePath: safeOutputPath,
          name: path.basename(safeOutputPath),
          size: byteLength,
        };
      } catch (error: unknown) {
        throw formatSafeIpcError(error, 'general');
      } finally {
        zeroize(keyfileBuffer);
      }
    },
  );

  ipcMain.handle(
    IPC_CHANNELS.INSPECT_KDOC,
    async (
      event: IpcMainInvokeEvent,
      rawRequest: unknown,
    ): Promise<InspectKdocResult> => {
      let kdocBuffer: Buffer | null = null;
      try {
        assertEventSender(event);
        const request = validateInspectKdocRequest(rawRequest);
        if (enforceApprovedPaths) {
          approvedPaths.assertApproved(request.inputPath);
        }
        const kdocFile = await readValidatedKdocFile(request.inputPath);
        kdocBuffer = kdocFile.buffer;

        const inspection = inspectKdocContainer(kdocFile.buffer);
        const version: 1 | 2 | 3 =
          inspection.version === 3 ? 3 : inspection.version === 2 ? 2 : 1;
        const sourceFormat: 'kdoc' | 'kdoc-html' =
          kdocFile.ext === KDOC_HTML_EXTENSION ? 'kdoc-html' : 'kdoc';

        return {
          version,
          cipherMode: inspection.cipherMode,
          securityProfile: inspection.securityProfile,
          memoryKiB: inspection.memoryKiB,
          iterations: inspection.iterations,
          parallelism: inspection.parallelism,
          requiresKeyfile: inspection.requiresKeyfile,
          isPadded: inspection.isPadded,
          totalSize: inspection.totalSize,
          sourceFormat,
        };
      } catch (error: unknown) {
        throw formatSafeIpcError(error, 'general');
      } finally {
        zeroize(kdocBuffer);
      }
    },
  );

  ipcMain.handle(
    IPC_CHANNELS.RUN_SELF_TEST,
    async (event: IpcMainInvokeEvent): Promise<CryptoSelfTestReport> => {
      try {
        assertEventSender(event);
        return await runCryptoSelfTest();
      } catch (error: unknown) {
        throw formatSafeIpcError(error, 'general');
      }
    },
  );

  ipcMain.handle(
    IPC_CHANNELS.SET_CONTENT_PROTECTION,
    (
      event: IpcMainInvokeEvent,
      rawRequest: unknown,
    ): ContentProtectionState => {
      try {
        assertEventSender(event);
        const request = validateSetContentProtectionRequest(rawRequest);
        const enabled = contentProtection.setEnabled(request.enabled);
        return { enabled };
      } catch (error: unknown) {
        throw formatSafeIpcError(error, 'general');
      }
    },
  );

  ipcMain.handle(
    IPC_CHANNELS.GET_CONTENT_PROTECTION,
    (event: IpcMainInvokeEvent): ContentProtectionState => {
      try {
        assertEventSender(event);
        return { enabled: contentProtection.getEnabled() };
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
      let keyfileBuffer: Buffer | null = null;
      let keyOwnedByManager = false;

      try {
        assertEventSender(event);
        const request = validateEncryptFileRequest(rawRequest);
        if (enforceApprovedPaths) {
          approvedPaths.assertApproved(request.inputPath);
          if (request.keyfilePath !== undefined) {
            approvedPaths.assertApproved(request.keyfilePath);
          }
        }
        const operationId =
          request.operationId ?? crypto.randomBytes(8).toString('hex');
        const securityProfile: IpcSecurityProfile =
          request.securityProfile ?? 'standard';
        const cipherMode: IpcCipherMode = request.cipherMode ?? 'aes-256-gcm';
        const enablePadding = request.enablePadding === true;
        const usedKeyfile = request.keyfilePath !== undefined;

        emitProgressSafe(event, operationId, 'encrypt', 'reading', 10);
        const document = await readValidatedDocumentFile(request.inputPath);
        documentBuffer = document.buffer;

        if (request.keyfilePath !== undefined) {
          keyfileBuffer = await readKeyfileBytes(request.keyfilePath);
        }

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

        if (
          isSameLocalPath(outputPath, document.filePath) ||
          (request.keyfilePath !== undefined &&
            isSameLocalPath(outputPath, request.keyfilePath))
        ) {
          throw new KilitDocError(
            'INVALID_FILE_PATH',
            'Çıktı dosyası kaynak belgenin veya anahtar dosyasının üzerine yazılamaz.',
          );
        }

        emitProgressSafe(event, operationId, 'encrypt', 'deriving-key', 35);
        const generated = generateAccessKey({
          length: request.keyLength,
          profile: request.alphabetProfile,
        });
        keyBuffer = stringToSensitiveBuffer(generated.key);

        const sealed = await rateLimiter.runWithGlobalLimit(() =>
          sealKdoc(
            document.buffer,
            {
              originalName: document.name,
              extension: document.ext,
              mimeType: document.mimeType,
            },
            keyBuffer!,
            {
              securityProfile,
              cipherMode,
              enablePadding,
              ...(keyfileBuffer !== null ? { keyfileBytes: keyfileBuffer } : {}),
            },
          ),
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
          securityProfile,
          cipherMode,
          isPadded: enablePadding,
          usedKeyfile,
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
        zeroize(documentBuffer, keyfileBuffer);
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
      let keyfileBuffer: Buffer | null = null;
      let kdocBuffer: Buffer | null = null;
      let plaintextBuffer: Buffer | null = null;
      let rateLimitKey: string | null = null;

      try {
        assertEventSender(event);
        const request = validateDecryptFileRequest(rawRequest);
        if (enforceApprovedPaths) {
          approvedPaths.assertApproved(request.inputPath);
          if (request.keyfilePath !== undefined) {
            approvedPaths.assertApproved(request.keyfilePath);
          }
        }
        const operationId =
          request.operationId ?? crypto.randomBytes(8).toString('hex');
        const initialRateLimitKey = path.resolve(request.inputPath);
        rateLimitKey = initialRateLimitKey;

        keyBuffer = stringToSensitiveBuffer(request.accessKey);

        // Kritik KDF/çözme bölgesi aynı dosya için seri ve global eşzamanlılık sınırlı çalışır
        // (Save dialog ve disk yazımı kilidin dışında tutulur).
        const { kdocFile, opened } = await rateLimiter.runSerialized(
          initialRateLimitKey,
          async () => {
            await rateLimiter.waitBeforeAttempt(initialRateLimitKey);

            emitProgressSafe(event, operationId, 'decrypt', 'reading', 15);
            const loadedKdoc = await readValidatedKdocFile(request.inputPath);
            kdocBuffer = loadedKdoc.buffer;
            rateLimitKey = loadedKdoc.filePath;

            if (request.keyfilePath !== undefined) {
              keyfileBuffer = await readKeyfileBytes(request.keyfilePath);
            }

            emitProgressSafe(event, operationId, 'decrypt', 'deriving-key', 40);
            try {
              const decrypted = await openKdoc(
                loadedKdoc.buffer,
                keyBuffer!,
                keyfileBuffer !== null ? { keyfileBytes: keyfileBuffer } : {},
              );
              rateLimiter.reset(loadedKdoc.filePath);
              return { kdocFile: loadedKdoc, opened: decrypted };
            } catch (decryptErr: unknown) {
              if (
                isKilitDocError(decryptErr) &&
                DECRYPT_ORACLE_SAFE_CODES.has(decryptErr.code)
              ) {
                await rateLimiter.applyFailureDelay(loadedKdoc.filePath);
              }
              throw decryptErr;
            }
          },
        );
        plaintextBuffer = opened.plaintext;
        emitProgressSafe(event, operationId, 'decrypt', 'decrypting', 75);

        const fallbackExt =
          opened.metadata.extension.startsWith('.')
            ? opened.metadata.extension
            : '';
        const sanitizedOriginalName = sanitizeDecryptedFileName(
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
        const sanitizedChosenName = sanitizeDecryptedFileName(
          path.basename(saveResult.filePath),
          'cozulen-belge',
          fallbackExt,
        );
        const safeOutputPath = resolveSafeOutputPath(
          targetDir,
          sanitizedChosenName,
        );

        if (
          isSameLocalPath(safeOutputPath, kdocFile.filePath) ||
          (request.keyfilePath !== undefined &&
            isSameLocalPath(safeOutputPath, request.keyfilePath))
        ) {
          throw new KilitDocError(
            'INVALID_FILE_PATH',
            'Çözülen belge şifreli paketin veya anahtar dosyasının üzerine yazılamaz.',
          );
        }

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
        void rateLimitKey;
        throw formatSafeIpcError(error, 'decrypt');
      } finally {
        zeroize(keyBuffer, keyfileBuffer, kdocBuffer, plaintextBuffer);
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
        assertEventSender(event);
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
        assertEventSender(event);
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
        assertEventSender(event);
        const cleared = await clipboardGuard.clearNow();
        return { cleared };
      } catch (error: unknown) {
        throw formatSafeIpcError(error, 'general');
      }
    },
  );
}
