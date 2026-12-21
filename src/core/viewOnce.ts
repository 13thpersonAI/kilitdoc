import crypto from 'node:crypto';
import { KilitDocError } from './errors.js';
import { stringToSensitiveBuffer, zeroize } from './memory.js';

export type ViewOnceSessionState = 'CREATED' | 'REVEALED_ONCE' | 'DESTROYED';

export interface ViewOnceKeyManagerOptions {
  /**
   * Oturumun kullanıcı onayı olmadan bellekte kalabileceği azami süre (ms).
   * Süre dolduğunda anahtar tamponu otomatik olarak zeroize edilir ve silinir.
   * Varsayılan: 10 dakika (600_000 ms). `0` verilirse zaman aşımı devre dışı kalır.
   */
  readonly sessionTtlMs?: number;
}

interface SessionEntry {
  readonly keyBuffer: Buffer;
  state: ViewOnceSessionState;
  timer: ReturnType<typeof setTimeout> | null;
}

export const VIEW_ONCE_DEFAULT_TTL_MS = 10 * 60 * 1000;
export const VIEW_ONCE_MAX_ACTIVE_SESSIONS = 16;
const SESSION_ID_BYTES = 16;
const MAX_TRACKED_DESTROYED_IDS = 1024;

function toOwnedBuffer(input: Buffer | Uint8Array | string): Buffer {
  if (typeof input === 'string') {
    return stringToSensitiveBuffer(input);
  }
  if (Buffer.isBuffer(input)) {
    return input;
  }
  return Buffer.from(input.buffer, input.byteOffset, input.byteLength);
}

/**
 * Tek Seferlik Anahtar (View-Once) yaşam döngüsü yöneticisi.
 *
 * Durum makinesi: `CREATED` -> `REVEALED_ONCE` -> `DESTROYED`.
 * - `consumeOnce` (veya `revealOnce`) anahtarı yalnızca 1 kez döndürür;
 *   ikinci çağrıda kesin olarak `KEY_ALREADY_CONSUMED` fırlatır.
 * - `readForClipboard` yalnızca ana süreç içi pano kopyalama amacıyla aktif
 *   (henüz onaylanıp yok edilmemiş) oturumdan okuma yapar; renderer'a sızdırmaz.
 * - `confirmAndDestroy` ve `destroyAll` tüm dahili Buffer'ları `zeroize` ile
 *   sıfırlar ve haritadan siler. Diske veya loglara asla yazım yapılmaz.
 */
export class ViewOnceKeyManager {
  private readonly sessions = new Map<string, SessionEntry>();
  private readonly destroyedSessionIds = new Set<string>();
  private readonly sessionTtlMs: number;

  public constructor(options: ViewOnceKeyManagerOptions = {}) {
    const ttl = options.sessionTtlMs ?? VIEW_ONCE_DEFAULT_TTL_MS;
    if (typeof ttl !== 'number' || !Number.isFinite(ttl) || ttl < 0) {
      throw new KilitDocError(
        'INVALID_KEY_POLICY',
        'View-Once oturum zaman aşımı süresi negatif olmayan sonlu bir sayı olmalıdır.',
      );
    }
    this.sessionTtlMs = ttl;
  }

  public get activeSessionCount(): number {
    return this.sessions.size;
  }

  /**
   * Verilen hassas anahtar tamponu için yeni bir View-Once oturumu oluşturur.
   * Verilen `Buffer` mülkiyeti yöneticiye geçer ve yok etme anında yerinde sıfırlanır.
   */
  public createSession(keyInput: Buffer | Uint8Array | string): string {
    const keyBuffer = toOwnedBuffer(keyInput);
    if (keyBuffer.byteLength === 0) {
      throw new KilitDocError(
        'INVALID_KEY_POLICY',
        'View-Once oturumu için boş erişim anahtarı kabul edilemez.',
      );
    }

    if (this.sessions.size >= VIEW_ONCE_MAX_ACTIVE_SESSIONS) {
      const oldestSessionId = this.sessions.keys().next().value;
      if (oldestSessionId !== undefined) {
        this.confirmAndDestroy(oldestSessionId);
      }
    }

    const sessionId = crypto.randomBytes(SESSION_ID_BYTES).toString('hex');
    const entry: SessionEntry = {
      keyBuffer,
      state: 'CREATED',
      timer: null,
    };

    if (this.sessionTtlMs > 0) {
      const timer = setTimeout(() => {
        this.confirmAndDestroy(sessionId);
      }, this.sessionTtlMs);
      timer.unref?.();
      entry.timer = timer;
    }

    this.sessions.set(sessionId, entry);
    return sessionId;
  }

  /**
   * Anahtarı oturum başına kesinlikle YALNIZCA 1 KEZ döndürür.
   * İkinci çağrıda veya yok edilmiş oturumda `KEY_ALREADY_CONSUMED` fırlatır.
   */
  public consumeOnce(sessionId: string): string {
    if (typeof sessionId !== 'string' || sessionId.length === 0) {
      throw new KilitDocError(
        'KEY_SESSION_NOT_FOUND',
        'Geçersiz tek seferlik anahtar oturum kimliği.',
      );
    }

    const entry = this.sessions.get(sessionId);
    if (!entry) {
      if (this.destroyedSessionIds.has(sessionId)) {
        throw new KilitDocError(
          'KEY_ALREADY_CONSUMED',
          'Tek seferlik erişim anahtarı zaten tüketildi ve bellekten silindi.',
        );
      }
      throw new KilitDocError(
        'KEY_SESSION_NOT_FOUND',
        'Tek seferlik erişim anahtarı oturumu bulunamadı.',
      );
    }

    if (entry.state !== 'CREATED') {
      throw new KilitDocError(
        'KEY_ALREADY_CONSUMED',
        'Tek seferlik erişim anahtarı zaten görüntülendi ve ikinci kez okunamaz.',
      );
    }

    entry.state = 'REVEALED_ONCE';
    return entry.keyBuffer.toString('utf8');
  }

  /**
   * `consumeOnce` için eş anlamlı yardımcı (durum makinesi: `CREATED` -> `REVEALED_ONCE`).
   */
  public revealOnce(sessionId: string): string {
    return this.consumeOnce(sessionId);
  }

  /**
   * Yalnızca ana süreç içi pano kopyalama (`kilitdoc:copy-key`) amacıyla,
   * henüz kullanıcı tarafından onaylanıp yok edilmemiş aktif oturumdan anahtarı okur.
   * Döndürülen değer asla renderer sürecine geri gönderilmemelidir.
   */
  public readForClipboard(sessionId: string): string {
    if (typeof sessionId !== 'string' || sessionId.length === 0) {
      throw new KilitDocError(
        'KEY_SESSION_NOT_FOUND',
        'Geçersiz tek seferlik anahtar oturum kimliği.',
      );
    }

    const entry = this.sessions.get(sessionId);
    if (!entry) {
      if (this.destroyedSessionIds.has(sessionId)) {
        throw new KilitDocError(
          'KEY_ALREADY_CONSUMED',
          'Anahtar oturumu kapatıldığı için panoya kopyalanamaz.',
        );
      }
      throw new KilitDocError(
        'KEY_SESSION_NOT_FOUND',
        'Pano kopyalama için aktif anahtar oturumu bulunamadı.',
      );
    }

    if (entry.state === 'DESTROYED') {
      throw new KilitDocError(
        'KEY_ALREADY_CONSUMED',
        'Anahtar oturumu zaten yok edildi.',
      );
    }

    return entry.keyBuffer.toString('utf8');
  }

  /**
   * Belirtilen oturumun anahtar tamponunu `zeroize` ile sıfırlar, zamanlayıcısını
   * iptal eder ve haritadan kalıcı olarak siler.
   */
  public confirmAndDestroy(sessionId: string): boolean {
    if (typeof sessionId !== 'string' || sessionId.length === 0) {
      return false;
    }

    const entry = this.sessions.get(sessionId);
    if (!entry) {
      return false;
    }

    if (entry.timer !== null) {
      clearTimeout(entry.timer);
      entry.timer = null;
    }

    zeroize(entry.keyBuffer);
    entry.state = 'DESTROYED';
    this.sessions.delete(sessionId);
    this.trackDestroyedId(sessionId);
    return true;
  }

  /**
   * Tüm aktif oturumların dahili tamponlarını sıfırlar, zamanlayıcıları iptal eder
   * ve haritayı tamamen temizler (pencere/uygulama kapanış kancaları için).
   */
  public destroyAll(): number {
    let destroyedCount = 0;
    for (const [sessionId, entry] of this.sessions.entries()) {
      if (entry.timer !== null) {
        clearTimeout(entry.timer);
        entry.timer = null;
      }
      zeroize(entry.keyBuffer);
      entry.state = 'DESTROYED';
      this.trackDestroyedId(sessionId);
      destroyedCount += 1;
    }
    this.sessions.clear();
    return destroyedCount;
  }

  /**
   * Oturumun mevcut yaşam döngüsü durumunu döndürür (anahtar değerini asla döndürmez).
   */
  public getSessionState(sessionId: string): ViewOnceSessionState | null {
    const entry = this.sessions.get(sessionId);
    if (entry) {
      return entry.state;
    }
    if (this.destroyedSessionIds.has(sessionId)) {
      return 'DESTROYED';
    }
    return null;
  }

  private trackDestroyedId(sessionId: string): void {
    if (this.destroyedSessionIds.size >= MAX_TRACKED_DESTROYED_IDS) {
      const oldest = this.destroyedSessionIds.values().next().value;
      if (oldest !== undefined) {
        this.destroyedSessionIds.delete(oldest);
      }
    }
    this.destroyedSessionIds.add(sessionId);
  }
}
