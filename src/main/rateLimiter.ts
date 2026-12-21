import path from 'node:path';
import { KilitDocError } from '../core/index.js';

/**
 * Dosya yolu bazlı Anti-Brute-Force artan bekleme (exponential backoff) yöneticisi.
 *
 * Varsayılan gecikme basamakları (başarısız deneme sayısına göre):
 * - 0 hata -> 0 ms
 * - 1. hata -> 500 ms
 * - 2. hata -> 1500 ms
 * - 3. hata -> 3000 ms
 * - 4+ hata -> 5000 ms (tavan)
 */
export const DEFAULT_RATE_LIMIT_DELAYS_MS: readonly number[] = Object.freeze([
  0, 500, 1500, 3000, 5000,
]);

const MAX_TRACKED_KEYS = 1024;
const DEFAULT_MAX_CONCURRENT_OPERATIONS = 2;
const DEFAULT_MAX_QUEUE_SIZE = 8;

export interface RateLimiterOptions {
  readonly delaysMs?: readonly number[];
  readonly sleep?: (ms: number) => Promise<void>;
  readonly maxConcurrent?: number;
  readonly maxQueueSize?: number;
}

function defaultSleep(ms: number): Promise<void> {
  return new Promise((resolve) => {
    const timer = setTimeout(resolve, ms);
    if (typeof timer.unref === 'function') {
      timer.unref();
    }
  });
}

function normalizeRateLimitKey(key: string): string {
  const trimmed = key.trim();
  const resolved = trimmed.length > 0 ? path.resolve(trimmed) : '';
  return process.platform === 'win32' ? resolved.toLowerCase() : resolved;
}

interface RateLimitEntry {
  failures: number;
  nextAllowedAtMs: number;
}

export class RateLimiter {
  private readonly delaysMs: readonly number[];
  private readonly sleepFn: (ms: number) => Promise<void>;
  private readonly maxConcurrent: number;
  private readonly maxQueueSize: number;
  private readonly entries = new Map<string, RateLimitEntry>();
  private readonly perKeyChains = new Map<string, Promise<void>>();
  private readonly perKeyPendingCount = new Map<string, number>();
  private readonly pendingGlobalQueue: Array<() => void> = [];
  private activeGlobalCount = 0;

  public constructor(options: RateLimiterOptions = {}) {
    const rawDelays = options.delaysMs ?? DEFAULT_RATE_LIMIT_DELAYS_MS;
    if (
      rawDelays.length === 0 ||
      rawDelays.some((ms) => !Number.isFinite(ms) || ms < 0)
    ) {
      throw new RangeError(
        'RateLimiter gecikme tablosu boş olmayan negatif-olmayan sayılardan oluşmalıdır.',
      );
    }
    const maxConcurrent =
      options.maxConcurrent ?? DEFAULT_MAX_CONCURRENT_OPERATIONS;
    const maxQueueSize = options.maxQueueSize ?? DEFAULT_MAX_QUEUE_SIZE;
    if (
      !Number.isInteger(maxConcurrent) ||
      maxConcurrent < 1 ||
      !Number.isInteger(maxQueueSize) ||
      maxQueueSize < 0
    ) {
      throw new RangeError(
        'RateLimiter eşzamanlılık ve kuyruk sınırları geçerli tamsayılar olmalıdır.',
      );
    }
    this.delaysMs = Object.freeze([...rawDelays]);
    this.sleepFn = options.sleep ?? defaultSleep;
    this.maxConcurrent = maxConcurrent;
    this.maxQueueSize = maxQueueSize;
  }

  /**
   * Ağır KDF (Argon2id) ve şifreleme işlemlerinde eşzamanlı bellek tüketimini (OOM DoS)
   * sınırlamak için global semafor uygular.
   */
  public async runWithGlobalLimit<T>(task: () => Promise<T>): Promise<T> {
    if (this.activeGlobalCount >= this.maxConcurrent) {
      if (this.pendingGlobalQueue.length >= this.maxQueueSize) {
        throw new KilitDocError(
          'FILE_IO_ERROR',
          'Çok fazla eşzamanlı kriptografik işlem isteği var; lütfen mevcut işlemin bitmesini bekleyin.',
        );
      }
      await new Promise<void>((resolve) => {
        this.pendingGlobalQueue.push(resolve);
      });
    }

    this.activeGlobalCount += 1;
    try {
      return await task();
    } finally {
      this.activeGlobalCount = Math.max(0, this.activeGlobalCount - 1);
      const next = this.pendingGlobalQueue.shift();
      if (next !== undefined) {
        next();
      }
    }
  }

  /**
   * Aynı dosya yolu için paralel şifre çözme isteklerini seri sıraya sokarak
   * soğuma (cooldown) atlatmayı ve RAM tükenmesini (OOM DoS) engeller.
   */
  public async runSerialized<T>(
    key: string,
    task: () => Promise<T>,
  ): Promise<T> {
    const normalized = normalizeRateLimitKey(key);
    const pendingCount = this.perKeyPendingCount.get(normalized) ?? 0;
    if (pendingCount >= this.maxQueueSize) {
      throw new KilitDocError(
        'FILE_IO_ERROR',
        'Çok fazla eşzamanlı kriptografik işlem isteği var; lütfen mevcut işlemin bitmesini bekleyin.',
      );
    }

    this.perKeyPendingCount.set(normalized, pendingCount + 1);
    const previous = this.perKeyChains.get(normalized) ?? Promise.resolve();

    let releaseChain!: () => void;
    const currentChain = new Promise<void>((resolve) => {
      releaseChain = resolve;
    });
    const combinedChain = previous.then(() => currentChain);
    this.perKeyChains.set(normalized, combinedChain);

    try {
      await previous;
      return await this.runWithGlobalLimit(task);
    } finally {
      releaseChain();
      const remaining = (this.perKeyPendingCount.get(normalized) ?? 1) - 1;
      if (remaining <= 0) {
        this.perKeyPendingCount.delete(normalized);
        if (this.perKeyChains.get(normalized) === combinedChain) {
          this.perKeyChains.delete(normalized);
        }
      } else {
        this.perKeyPendingCount.set(normalized, remaining);
      }
    }
  }

  /**
   * Belirtilen anahtar için bir başarısız deneme kaydeder ve uygulanacak
   * gecikmeyi (ms) döndürür.
   */
  public recordFailure(key: string): number {
    const normalized = normalizeRateLimitKey(key);
    const existing = this.entries.get(normalized);
    const nextFailures = (existing?.failures ?? 0) + 1;
    const delayMs = this.resolveDelayForCount(nextFailures);

    if (!existing && this.entries.size >= MAX_TRACKED_KEYS) {
      const oldestKey = this.entries.keys().next().value;
      if (oldestKey !== undefined) {
        this.entries.delete(oldestKey);
      }
    }

    this.entries.set(normalized, {
      failures: nextFailures,
      nextAllowedAtMs: Date.now() + delayMs,
    });
    return delayMs;
  }

  /**
   * Belirtilen anahtar için güncel başarısız deneme sayısına karşılık gelen
   * bekleme süresini (ms) döndürür.
   */
  public getPendingDelayMs(key: string): number {
    const normalized = normalizeRateLimitKey(key);
    const entry = this.entries.get(normalized);
    return this.resolveDelayForCount(entry?.failures ?? 0);
  }

  /**
   * Belirtilen anahtarın mevcut ardışık başarısız deneme sayısını döndürür.
   */
  public getFailureCount(key: string): number {
    const normalized = normalizeRateLimitKey(key);
    return this.entries.get(normalized)?.failures ?? 0;
  }

  /**
   * Paralel IPC çağrılarının bekleme süresini atlamasını önlemek için
   * soğuma (cooldown) süresi dolana kadar asenkron bekler.
   */
  public async waitBeforeAttempt(key: string): Promise<number> {
    const normalized = normalizeRateLimitKey(key);
    const entry = this.entries.get(normalized);
    if (!entry) {
      return 0;
    }
    const remainingMs = entry.nextAllowedAtMs - Date.now();
    if (remainingMs > 0) {
      await this.sleepFn(remainingMs);
      return remainingMs;
    }
    return 0;
  }

  /**
   * Başarısız denemeyi kaydeder ve hesaplanan gecikme süresi boyunca asenkron bekler.
   */
  public async applyFailureDelay(key: string): Promise<number> {
    const delayMs = this.recordFailure(key);
    if (delayMs > 0) {
      await this.sleepFn(delayMs);
    }
    return delayMs;
  }

  /**
   * Başarılı çözme sonrası ilgili dosya yolunun hata sayacını ve soğuma süresini sıfırlar.
   */
  public reset(key: string): void {
    const normalized = normalizeRateLimitKey(key);
    this.entries.delete(normalized);
  }

  /**
   * Tüm takip edilen başarısız deneme sayaçlarını temizler.
   */
  public clearAll(): void {
    this.entries.clear();
  }

  private resolveDelayForCount(failureCount: number): number {
    if (failureCount <= 0) {
      return this.delaysMs[0] ?? 0;
    }
    const index = Math.min(failureCount, this.delaysMs.length - 1);
    return this.delaysMs[index] ?? 0;
  }
}
