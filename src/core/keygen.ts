import crypto from 'node:crypto';
import { KilitDocError } from './errors.js';

export type AlphabetProfileId =
  | 'readable-safe'
  | 'alphanumeric'
  | 'extended-safe'
  | 'full-symbol';

export interface AlphabetProfileDefinition {
  readonly id: AlphabetProfileId;
  readonly label: string;
  readonly chars: string;
  readonly size: number;
  readonly bitsPerChar: number;
  readonly excludesAmbiguous: boolean;
}

export interface KeyGenerationOptions {
  readonly length?: number;
  readonly profile?: AlphabetProfileId;
}

export interface KeyEntropyInfo {
  readonly profile: AlphabetProfileId;
  readonly label: string;
  readonly length: number;
  readonly alphabetSize: number;
  readonly bitsPerChar: number;
  readonly entropyBits: number;
  readonly excludesAmbiguous: boolean;
}

export interface GeneratedAccessKey extends KeyEntropyInfo {
  readonly key: string;
}

export const KEY_MIN_LENGTH = 16;
export const KEY_DEFAULT_LENGTH = 20;
export const KEY_MAX_LENGTH = 32;
export const DEFAULT_ALPHABET_PROFILE: AlphabetProfileId = 'readable-safe';

const READABLE_SAFE_CHARS =
  'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%&*-_?';
const ALPHANUMERIC_CHARS =
  'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';
const EXTENDED_SAFE_CHARS =
  'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!@#$%&*-_?';
const FULL_SYMBOL_CHARS =
  'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!@#$%&*-_?+=^~:;';

function createProfile(
  id: AlphabetProfileId,
  label: string,
  chars: string,
  excludesAmbiguous: boolean,
): AlphabetProfileDefinition {
  return Object.freeze({
    id,
    label,
    chars,
    size: chars.length,
    bitsPerChar: Math.log2(chars.length),
    excludesAmbiguous,
  });
}

export const ALPHABET_PROFILES: Readonly<
  Record<AlphabetProfileId, AlphabetProfileDefinition>
> = Object.freeze({
  'readable-safe': createProfile(
    'readable-safe',
    'Okunabilir Güvenli Alfabe (N=67)',
    READABLE_SAFE_CHARS,
    true,
  ),
  alphanumeric: createProfile(
    'alphanumeric',
    'Alfanümerik Alfabe (N=62)',
    ALPHANUMERIC_CHARS,
    false,
  ),
  'extended-safe': createProfile(
    'extended-safe',
    'Genişletilmiş Güvenli Alfabe (N=72)',
    EXTENDED_SAFE_CHARS,
    false,
  ),
  'full-symbol': createProfile(
    'full-symbol',
    'Tam Sembollü Alfabe (N=78)',
    FULL_SYMBOL_CHARS,
    false,
  ),
});

export function getAlphabetProfile(
  profile: AlphabetProfileId = DEFAULT_ALPHABET_PROFILE,
): AlphabetProfileDefinition {
  if (typeof profile !== 'string' || !Object.hasOwn(ALPHABET_PROFILES, profile)) {
    throw new KilitDocError(
      'INVALID_KEY_POLICY',
      'Geçersiz alfabe profili belirtildi.',
    );
  }
  return ALPHABET_PROFILES[profile];
}

export function validateKeyLength(length: number): void {
  if (
    typeof length !== 'number' ||
    !Number.isInteger(length) ||
    length < KEY_MIN_LENGTH ||
    length > KEY_MAX_LENGTH
  ) {
    throw new KilitDocError(
      'INVALID_KEY_POLICY',
      `Anahtar uzunluğu ${KEY_MIN_LENGTH} ile ${KEY_MAX_LENGTH} karakter arasında bir tamsayı olmalıdır.`,
    );
  }
}

/**
 * Shannon entropisi hesabı: H = L * log2(N) ve profil metadatası.
 */
export function calculateEntropyBits(
  length: number,
  profile: AlphabetProfileId = DEFAULT_ALPHABET_PROFILE,
): KeyEntropyInfo {
  const def = getAlphabetProfile(profile);
  if (typeof length !== 'number' || !Number.isInteger(length) || length <= 0) {
    throw new KilitDocError(
      'INVALID_KEY_POLICY',
      'Entropi hesabı için anahtar uzunluğu pozitif bir tamsayı olmalıdır.',
    );
  }

  return {
    profile: def.id,
    label: def.label,
    length,
    alphabetSize: def.size,
    bitsPerChar: def.bitsPerChar,
    entropyBits: length * def.bitsPerChar,
    excludesAmbiguous: def.excludesAmbiguous,
  };
}

/**
 * Node.js CSPRNG (`crypto.randomInt`) kullanarak modulo sapmasız (rejection-sampling)
 * yüksek entropili tek seferlik erişim anahtarı üretir.
 */
export function generateAccessKey(
  options: KeyGenerationOptions = {},
): GeneratedAccessKey {
  const length = options.length ?? KEY_DEFAULT_LENGTH;
  const profileId = options.profile ?? DEFAULT_ALPHABET_PROFILE;

  validateKeyLength(length);
  const profile = getAlphabetProfile(profileId);
  const chars = profile.chars;
  const alphabetSize = chars.length;

  const picked: string[] = new Array<string>(length);
  for (let i = 0; i < length; i += 1) {
    const index = crypto.randomInt(0, alphabetSize);
    const char = chars[index];
    if (char === undefined) {
      throw new KilitDocError(
        'INVALID_KEY_POLICY',
        'CSPRNG karakter seçimi beklenmeyen bir sınır hatasıyla karşılaştı.',
      );
    }
    picked[i] = char;
  }

  const entropy = calculateEntropyBits(length, profile.id);
  return {
    ...entropy,
    key: picked.join(''),
  };
}
