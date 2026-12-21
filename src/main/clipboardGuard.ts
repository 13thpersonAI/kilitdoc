import {
  computeSha256Hex,
  constantTimeSha256HexEqual,
  KilitDocError,
  stringToSensitiveBuffer,
  zeroize,
} from '../core/index.js';

export const DEFAULT_CLIPBOARD_AUTO_CLEAR_SECONDS = 30;
export const MIN_CLIPBOARD_AUTO_CLEAR_SECONDS = 5;
export const MAX_CLIPBOARD_AUTO_CLEAR_SECONDS = 300;

/**
 * Test edilebilir pano adaptörü (Electron 45.7.0 async `clipboard` veya birim test sahte adaptörü).
 */
export interface ClipboardAdapter {
  readText(): string | Promise<string>;
  writeText(text: string): void | Promise<void>;
  clear?(): void | Promise<void>;
}

export interface CopySensitiveResult {
  readonly autoClearSeconds: number;
  readonly expiresAt: number;
}

export interface ClipboardGuardOptions {
  readonly onAutoCleared?: () => void;
}

function hashTextZeroized(text: string): string {
  const buf = stringToSensitiveBuffer(text);
  try {
    return computeSha256Hex(buf);
  } finally {
    zeroize(buf);
  }
}

export function validateAutoClearSeconds(seconds: number): number {
  if (
    typeof seconds !== 'number' ||
    !Number.isInteger(seconds) ||
    seconds < MIN_CLIPBOARD_AUTO_CLEAR_SECONDS ||
    seconds > MAX_CLIPBOARD_AUTO_CLEAR_SECONDS
  ) {
    throw new KilitDocError(
      'INVALID_IPC_PAYLOAD',
      `Pano otomatik temizleme süresi ${MIN_CLIPBOARD_AUTO_CLEAR_SECONDS} ile ${MAX_CLIPBOARD_AUTO_CLEAR_SECONDS} saniye arasında bir tamsayı olmalıdır.`,
    );
  }
  return seconds;
}

/**
 * Electron 45.7.0 `clipboard` modülünü `ClipboardAdapter` arayüzüne uyarlar.
 */
export function createElectronClipboardAdapter(electronClipboard: {
  readText(): string | Promise<string>;
  writeText(text: string): void | Promise<void>;
  clear(): void;
}): ClipboardAdapter {
  return {
    readText: () => electronClipboard.readText(),
    writeText: (text: string) => electronClipboard.writeText(text),
    clear: () => {
      electronClipboard.clear();
    },
  };
}

/**
 * Hassas erişim anahtarlarını panoya kopyalayıp belirli bir süre (varsayılan 30 sn)
 * sonunda güvenli biçimde temizleyen pano güvenlik yöneticisi.
 *
 * - Düz metin anahtarı RAM'de tutmaz; yalnızca SHA-256 özetini saklar.
 * - Süre dolduğunda mevcut pano içeriği hâlâ aynı SHA-256 özetine sahipse panoyu
 *   `""` ile temizler; kullanıcı başka bir metin kopyaladıysa ona asla dokunmaz.
 */
export class ClipboardGuard {
  private readonly adapter: ClipboardAdapter;
  private readonly onAutoCleared: (() => void) | undefined;
  private expectedDigestHex: string | null = null;
  private timer: ReturnType<typeof setTimeout> | null = null;
  private expiresAtMs: number | null = null;
  private generation = 0;

  public constructor(
    adapter: ClipboardAdapter,
    options: ClipboardGuardOptions = {},
  ) {
    this.adapter = adapter;
    this.onAutoCleared = options.onAutoCleared;
  }

  public get isArmed(): boolean {
    return this.expectedDigestHex !== null;
  }

  public getRemainingSeconds(): number {
    if (this.expiresAtMs === null) {
      return 0;
    }
    const diffMs = this.expiresAtMs - Date.now();
    return diffMs > 0 ? Math.ceil(diffMs / 1000) : 0;
  }

  /**
   * Hassas metni panoya yazar, SHA-256 özetini bellekte kaydeder ve otomatik temizleme
   * zamanlayıcısını başlatır.
   */
  public async copySensitive(
    text: string,
    autoClearSeconds: number = DEFAULT_CLIPBOARD_AUTO_CLEAR_SECONDS,
  ): Promise<CopySensitiveResult> {
    if (typeof text !== 'string' || text.length === 0) {
      throw new KilitDocError(
        'INVALID_KEY_POLICY',
        'Panoya kopyalanacak hassas metin boş olamaz.',
      );
    }

    const validatedSeconds = validateAutoClearSeconds(autoClearSeconds);
    this.cancelTimerOnly();
    this.generation += 1;
    const currentGen = this.generation;

    const digestHex = hashTextZeroized(text);
    await this.adapter.writeText(text);

    // Yazma sırasında daha yeni bir işlem veya clearNow geldiyse eski durumu yazma
    if (currentGen !== this.generation) {
      return {
        autoClearSeconds: validatedSeconds,
        expiresAt: Date.now(),
      };
    }

    this.expectedDigestHex = digestHex;
    const expiresAt = Date.now() + validatedSeconds * 1000;
    this.expiresAtMs = expiresAt;

    const timer = setTimeout(() => {
      void this.clearIfMatches(true, currentGen);
    }, validatedSeconds * 1000);
    timer.unref?.();
    this.timer = timer;

    return {
      autoClearSeconds: validatedSeconds,
      expiresAt,
    };
  }

  /**
   * `copySensitive` için eş anlamlı yardımcı.
   */
  public async copySensitiveText(
    text: string,
    ttlSeconds: number = DEFAULT_CLIPBOARD_AUTO_CLEAR_SECONDS,
  ): Promise<CopySensitiveResult> {
    return this.copySensitive(text, ttlSeconds);
  }

  /**
   * Aktif zamanlayıcıyı iptal eder ve panodaki metin hâlâ kopyalanan hassas
   * anahtarla eşleşiyorsa panoyu anında `""` ile temizler.
   *
   * @param force `true` verilirse pano eşleşmese dahi panoyu temizler (varsayılan `false`).
   */
  public async clearNow(force = false): Promise<boolean> {
    this.cancelTimerOnly();
    this.generation += 1;
    const currentGen = this.generation;

    if (force) {
      this.expectedDigestHex = null;
      await this.wipeClipboard();
      return true;
    }

    return this.clearIfMatches(false, currentGen);
  }

  private cancelTimerOnly(): void {
    if (this.timer !== null) {
      clearTimeout(this.timer);
      this.timer = null;
    }
    this.expiresAtMs = null;
  }

  private async clearIfMatches(
    fromTimer: boolean,
    expectedGen: number,
    retryCount = 0,
  ): Promise<boolean> {
    if (expectedGen !== this.generation) {
      return false;
    }

    this.cancelTimerOnly();

    const expected = this.expectedDigestHex;
    this.expectedDigestHex = null;

    if (expected === null) {
      return false;
    }

    try {
      const currentText = await this.adapter.readText();
      if (expectedGen !== this.generation) {
        return false;
      }
      if (typeof currentText !== 'string' || currentText.length === 0) {
        return false;
      }

      const currentDigest = hashTextZeroized(currentText);
      if (!constantTimeSha256HexEqual(currentDigest, expected)) {
        // Kullanıcı panoya başka bir veri kopyalamış; üzerine yazma!
        return false;
      }

      await this.wipeClipboard();
      if (fromTimer) {
        this.onAutoCleared?.();
      }
      return true;
    } catch {
      // Windows UAC/ekran kilidi gibi geçici pano kilitlerinde birkaç kez yeniden dene
      if (fromTimer && retryCount < 3 && expectedGen === this.generation) {
        this.expectedDigestHex = expected;
        const retryTimer = setTimeout(() => {
          void this.clearIfMatches(true, expectedGen, retryCount + 1);
        }, 1000);
        retryTimer.unref?.();
        this.timer = retryTimer;
      }
      return false;
    }
  }

  private async wipeClipboard(): Promise<void> {
    await this.adapter.writeText('');
    if (this.adapter.clear) {
      await this.adapter.clear();
    }
  }
}
