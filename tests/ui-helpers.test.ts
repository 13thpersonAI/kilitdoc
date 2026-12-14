import { readdirSync, readFileSync, statSync } from 'node:fs';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import {
  calculateEntropyBits,
  createOperationId,
  extractErrorCode,
  formatBytes,
  formatFingerprintShort,
  formatKeyWithBlocks,
  getEntropyStrengthLabel,
  getFileExtension,
  getProgressStageInfo,
  KEY_DEFAULT_LENGTH,
  KEY_MAX_LENGTH,
  KEY_MIN_LENGTH,
  mapErrorToUserMessage,
  MAX_DOCUMENT_SIZE_BYTES,
  sanitizePastedKey,
  splitKeyIntoBlocks,
  SUPPORTED_DOCUMENT_EXTENSIONS,
  validateSelectedFile,
} from '../src/ui/utils/uiHelpers.js';

function collectFilesRecursive(dirPath: string): string[] {
  const entries = readdirSync(dirPath);
  const results: string[] = [];

  for (const entry of entries) {
    const fullPath = path.join(dirPath, entry);
    const stat = statSync(fullPath);
    if (stat.isDirectory()) {
      results.push(...collectFilesRecursive(fullPath));
    } else if (fullPath.endsWith('.ts') || fullPath.endsWith('.tsx')) {
      results.push(fullPath);
    }
  }

  return results;
}

describe('Faz 4 — UI saf yardımcı fonksiyonlar (uiHelpers)', () => {
  describe('4lü anahtar blok formatlayıcı (splitKeyIntoBlocks / formatKeyWithBlocks)', () => {
    it('20 karakterlik anahtarı 5 adet 4lü bloğa böler', () => {
      const raw = 'Ab3!Xk9@Lm2#Pq7$Zr8%';
      expect(splitKeyIntoBlocks(raw)).toEqual([
        'Ab3!',
        'Xk9@',
        'Lm2#',
        'Pq7$',
        'Zr8%',
      ]);
      expect(formatKeyWithBlocks(raw)).toBe(
        'Ab3! - Xk9@ - Lm2# - Pq7$ - Zr8%',
      );
    });

    it('16 ve 32 karakterlik sınır uzunluklarını eksiksiz gruplar', () => {
      const key16 = 'Ab3!Xk9@Lm2#Pq7$';
      const key32 = 'Ab3!Xk9@Lm2#Pq7$Zr8%Ct4&Vn6*Hw5?';

      expect(splitKeyIntoBlocks(key16)).toHaveLength(4);
      expect(splitKeyIntoBlocks(key32)).toHaveLength(8);
      expect(splitKeyIntoBlocks(key32).join('')).toBe(key32);
    });

    it('boş metin için boş dizi ve boş metin döner', () => {
      expect(splitKeyIntoBlocks('')).toEqual([]);
      expect(formatKeyWithBlocks('')).toBe('');
    });
  });

  describe('Yapıştırılan anahtar temizleyici (sanitizePastedKey)', () => {
    it('4lü blok boşluk, tire, en-dash ve em-dash ayraçlarını temizleyerek ham anahtarı döndürür', () => {
      const raw = 'Ab3!Xk9@Lm2#Pq7$Zr8%';

      expect(sanitizePastedKey('Ab3! - Xk9@ - Lm2# - Pq7$ - Zr8%', true)).toBe(
        raw,
      );
      expect(sanitizePastedKey('Ab3! – Xk9@ – Lm2# – Pq7$ – Zr8%', true)).toBe(
        raw,
      );
      expect(sanitizePastedKey('Ab3! — Xk9@ — Lm2# — Pq7$ — Zr8%', true)).toBe(
        raw,
      );
      expect(sanitizePastedKey('Ab3! Xk9@ Lm2# Pq7$ Zr8%', true)).toBe(raw);
      expect(sanitizePastedKey('Ab3!-Xk9@-Lm2#-Pq7$-Zr8%', true)).toBe(raw);
      expect(
        sanitizePastedKey('  \nAb3! - Xk9@ - Lm2# - Pq7$ - Zr8%\r\n  ', true),
      ).toBe(raw);
    });

    it('ham anahtarın kendi içinde geçen tekil tire (-) karakterini bozmadan korur', () => {
      const keyWithInternalHyphen = 'Ab-3!Xk9@Lm2#Pq7$Zr8';
      expect(sanitizePastedKey(keyWithInternalHyphen, true)).toBe(
        keyWithInternalHyphen,
      );
      expect(
        sanitizePastedKey('Ab-3 - !Xk9 - @Lm2 - #Pq7 - $Zr8', true),
      ).toBe(keyWithInternalHyphen);
    });

    it('otomatik ayraç temizleme kapalıyken yalnızca dış boşluk ve satır sonlarını kaldırır', () => {
      expect(sanitizePastedKey('  Ab3! - Xk9@  \n', false)).toBe(
        'Ab3! - Xk9@',
      );
    });
  });

  describe('UI entropi hesaplayıcı (calculateEntropyBits / getEntropyStrengthLabel)', () => {
    it('her alfabe profili için doğru Shannon entropisi (L * log2(N)) hesaplar', () => {
      expect(calculateEntropyBits(20, 'readable-safe')).toBeCloseTo(
        20 * Math.log2(67),
        2,
      );
      expect(calculateEntropyBits(16, 'alphanumeric')).toBeCloseTo(
        16 * Math.log2(62),
        2,
      );
      expect(calculateEntropyBits(20, 'extended-safe')).toBeCloseTo(
        20 * Math.log2(72),
        2,
      );
      expect(calculateEntropyBits(32, 'full-symbol')).toBeCloseTo(
        32 * Math.log2(78),
        2,
      );
    });

    it('varsayılan 20 karakter readable-safe profili 100 bitin üzerinde çok güçlü entropi verir', () => {
      const defaultBits = calculateEntropyBits(
        KEY_DEFAULT_LENGTH,
        'readable-safe',
      );
      expect(defaultBits).toBeGreaterThan(120);
      expect(getEntropyStrengthLabel(defaultBits).tier).toBe('very-strong');
      expect(
        getEntropyStrengthLabel(
          calculateEntropyBits(KEY_MAX_LENGTH, 'readable-safe'),
        ).tier,
      ).toBe('maximum');
      expect(
        getEntropyStrengthLabel(
          calculateEntropyBits(KEY_MIN_LENGTH, 'alphanumeric'),
        ).tier,
      ).toBe('strong');
    });

    it('geçersiz uzunluklar için 0 döndürür', () => {
      expect(calculateEntropyBits(0, 'readable-safe')).toBe(0);
      expect(calculateEntropyBits(-5, 'readable-safe')).toBe(0);
    });
  });

  describe('Hata kodu ayıklayıcı ve Türkçe mesaj eşleyici (extractErrorCode / mapErrorToUserMessage)', () => {
    it('Electron IPC sarmalanmış hata metninden hata kodunu güvenle çıkarır', () => {
      const electronError = new Error(
        "Error invoking remote method 'kilitdoc:decrypt-file': Error: [AUTH_FAILED] Anahtar hatalı.",
      );
      expect(extractErrorCode(electronError)).toBe('AUTH_FAILED');
    });

    it('AUTH_FAILED, CORRUPTED_CONTAINER ve INTEGRITY_MISMATCH için oracle sızdırmayan sade Türkçe mesaj üretir', () => {
      const auth = mapErrorToUserMessage(
        new Error('[AUTH_FAILED] auth error'),
        'decrypt',
      );
      const corrupted = mapErrorToUserMessage(
        new Error('[CORRUPTED_CONTAINER] bad tag'),
        'decrypt',
      );
      const mismatch = mapErrorToUserMessage(
        new Error('[INTEGRITY_MISMATCH] hash mismatch'),
        'decrypt',
      );

      expect(auth.title).toBe('Belge açılamadı');
      expect(auth.message).toBe(corrupted.message);
      expect(auth.message).toBe(mismatch.message);
      expect(auth.recoverable).toBe(true);
    });

    it('INVALID_FORMAT için geçerli .kdoc uyarısı üretir', () => {
      const mapped = mapErrorToUserMessage(
        new Error('[INVALID_FORMAT] bad magic'),
        'decrypt',
      );
      expect(mapped.code).toBe('INVALID_FORMAT');
      expect(mapped.message).toContain('.kdoc');
    });

    it('bilinmeyen hatalarda ham teknik İngilizce istisna veya stack trace sızdırmaz', () => {
      const rawError = new Error(
        'TypeError: Cannot read properties of undefined at /internal/secret.ts:42',
      );
      const mapped = mapErrorToUserMessage(rawError, 'encrypt');
      expect(mapped.code).toBe('UNKNOWN_ERROR');
      expect(mapped.message).not.toContain('TypeError');
      expect(mapped.message).not.toContain('/internal/secret.ts');
    });
  });

  describe('Dosya uzantısı ve boyut doğrulayıcı (validateSelectedFile)', () => {
    it('şifreleme modunda desteklenen 7 uzantının tamamını ve büyük harfli biçimini kabul eder', () => {
      for (const ext of SUPPORTED_DOCUMENT_EXTENSIONS) {
        const lower = validateSelectedFile(
          { name: `ornek${ext}`, size: 1024 },
          'encrypt',
        );
        const upper = validateSelectedFile(
          { name: `ORNEK${ext.toUpperCase()}`, size: 1024 },
          'encrypt',
        );
        expect(lower.valid).toBe(true);
        expect(upper.valid).toBe(true);
      }
    });

    it('şifreleme modunda desteklenmeyen uzantıları anlık Türkçe mesajla reddeder', () => {
      const exeRes = validateSelectedFile(
        { name: 'payload.exe', size: 2048 },
        'encrypt',
      );
      const kdocRes = validateSelectedFile(
        { name: 'paket.kdoc', size: 2048 },
        'encrypt',
      );

      expect(exeRes.valid).toBe(false);
      if (!exeRes.valid) {
        expect(exeRes.code).toBe('UNSUPPORTED_FILE_TYPE');
        expect(exeRes.message).toContain('.pdf');
      }
      expect(kdocRes.valid).toBe(false);
    });

    it('çözme modunda yalnızca .kdoc uzantısını kabul eder', () => {
      expect(
        validateSelectedFile(
          { name: 'sozlesme.pdf.kdoc', size: 4096 },
          'decrypt',
        ).valid,
      ).toBe(true);

      const wrongExt = validateSelectedFile(
        { name: 'sozlesme.pdf', size: 4096 },
        'decrypt',
      );
      expect(wrongExt.valid).toBe(false);
      if (!wrongExt.valid) {
        expect(wrongExt.code).toBe('UNSUPPORTED_FILE_TYPE');
        expect(wrongExt.message).toContain('.kdoc');
      }
    });

    it('0 baytlık boş ve 100 MB üzeri dosyaları reddeder', () => {
      const emptyRes = validateSelectedFile(
        { name: 'not.txt', size: 0 },
        'encrypt',
      );
      const hugeRes = validateSelectedFile(
        { name: 'buyuk.pdf', size: MAX_DOCUMENT_SIZE_BYTES + 1 },
        'encrypt',
      );

      expect(emptyRes.valid).toBe(false);
      if (!emptyRes.valid) {
        expect(emptyRes.code).toBe('EMPTY_FILE');
      }
      expect(hugeRes.valid).toBe(false);
      if (!hugeRes.valid) {
        expect(hugeRes.code).toBe('FILE_TOO_LARGE');
      }
    });
  });

  describe('Diğer saf yardımcılar (formatBytes, getFileExtension, formatFingerprintShort, createOperationId, getProgressStageInfo)', () => {
    it('boyut, uzantı, parmak izi, işlem kimliği ve aşama metinlerini doğru üretir', () => {
      expect(formatBytes(0)).toBe('0 B');
      expect(formatBytes(512)).toBe('512 B');
      expect(formatBytes(2048)).toBe('2.0 KB');
      expect(formatBytes(2.5 * 1024 * 1024)).toBe('2.50 MB');

      expect(getFileExtension('rapor.PDF')).toBe('.pdf');
      expect(getFileExtension('uzantisiz')).toBe('');

      const fp = formatFingerprintShort(
        '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef',
      );
      expect(fp).toBe('0123 4567 … 89ab cdef');

      const opA = createOperationId();
      const opB = createOperationId();
      expect(opA).toMatch(/^[0-9a-f]{16}$/);
      expect(opA).not.toBe(opB);

      expect(getProgressStageInfo('deriving-key', 'encrypt').label).toContain(
        'anahtar',
      );
      expect(getProgressStageInfo('decrypting', 'decrypt').label).toContain(
        'çözülüyor',
      );
    });
  });

  describe('UI katmanı güvenlik sınırı statik denetimi (src/ui)', () => {
    it('src/ui içinde node:crypto, node:fs, electron, localStorage, Math.random veya harici ağ çağrısı bulunmaz', () => {
      const uiDir = path.resolve(process.cwd(), 'src', 'ui');
      const uiFiles = collectFilesRecursive(uiDir);
      expect(uiFiles.length).toBeGreaterThan(0);

      const forbiddenPatterns: ReadonlyArray<{
        readonly name: string;
        readonly regex: RegExp;
      }> = [
        { name: 'node:crypto', regex: /node:crypto/ },
        { name: 'node:fs', regex: /node:fs/ },
        { name: 'electron import', regex: /from\s+['"]electron['"]/ },
        { name: 'Math.random', regex: /Math\.random\s*\(/ },
        { name: 'localStorage', regex: /\blocalStorage\b/ },
        { name: 'sessionStorage', regex: /\bsessionStorage\b/ },
        { name: 'indexedDB', regex: /\bindexedDB\b/i },
        { name: 'fetch API', regex: /\bfetch\s*\(/ },
        { name: 'external URL', regex: /https?:\/\// },
      ];

      for (const filePath of uiFiles) {
        const content = readFileSync(filePath, 'utf8');
        for (const rule of forbiddenPatterns) {
          expect(
            rule.regex.test(content),
            `${path.relative(process.cwd(), filePath)} dosyasında yasaklı desen bulundu: ${rule.name}`,
          ).toBe(false);
        }
      }
    });
  });
});
