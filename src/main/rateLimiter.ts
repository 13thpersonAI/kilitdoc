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

export interface RateLimiterOptions {
  readonly delaysMs?: readonly number[];
  readonly sleep?: (ms: number) => Promise<void>;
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
  return process.platform === 'win32' ? trimmed.toLowerCase() : trimmed;
}

export class RateLimiter {
  private readonly delaysMs: readonly number[];
  private readonly sleepFn: (ms: number) => Promise<void>;
  private readonly failures = new Map<string, number>();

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
    this.delaysMs = Object.freeze([...rawDelays]);
    this.sleepFn = options.sleep ?? defaultSleep;
  }

  /**
   * Belirtilen anahtar için bir başarısız deneme kaydeder ve uygulanacak
   * gecikmeyi (ms) döndürür.
   */
  public recordFailure(key: string): number {
    const normalized = normalizeRateLimitKey(key);
    const current = this.failures.get(normalized) ?? 0;
    const next = current + 1;

    if (!this.failures.has(normalized) && this.failures.size >= MAX_TRACKED_KEYS) {
      const oldestKey = this.failures.keys().next().value;
      if (oldestKey !== undefined) {
        this.failures.delete(oldestKey);
      }
    }

    this.failures.set(normalized, next);
    return this.resolveDelayForCount(next);
  }

  /**
   * Belirtilen anahtar için güncel başarısız deneme sayısına karşılık gelen
   * bekleme süresini (ms) döndürür.
   */
  public getPendingDelayMs(key: string): number {
    const normalized = normalizeRateLimitKey(key);
    const count = this.failures.get(normalized) ?? 0;
    return this.resolveDelayForCount(count);
  }

  /**
   * Belirtilen anahtarın mevcut ardışık başarısız deneme sayısını döndürür.
   */
  public getFailureCount(key: string): number {
    const normalized = normalizeRateLimitKey(key);
    return this.failures.get(normalized) ?? 0;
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
   * Başarılı çözme sonrası ilgili dosya yolunun hata sayacını sıfırlar.
   */
  public reset(key: string): void {
    const normalized = normalizeRateLimitKey(key);
    this.failures.delete(normalized);
  }

  /**
   * Tüm takip edilen başarısız deneme sayaçlarını temizler.
   */
  public clearAll(): void {
    this.failures.clear();
  }

  private resolveDelayForCount(failureCount: number): number {
    if (failureCount <= 0) {
      return this.delaysMs[0] ?? 0;
    }
    const index = Math.min(failureCount, this.delaysMs.length - 1);
    return this.delaysMs[index] ?? 0;
  }
}
