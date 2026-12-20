export type KilitDocErrorCode =
  | 'INVALID_KEY_POLICY'
  | 'INVALID_FORMAT'
  | 'UNSUPPORTED_VERSION'
  | 'UNSUPPORTED_ALGORITHM'
  | 'INVALID_KDF_PARAMS'
  | 'KEYFILE_REQUIRED'
  | 'AUTH_FAILED'
  | 'CORRUPTED_CONTAINER'
  | 'INTEGRITY_MISMATCH'
  | 'KEY_ALREADY_CONSUMED'
  | 'KEY_SESSION_NOT_FOUND'
  | 'UNSUPPORTED_FILE_TYPE'
  | 'FILE_TOO_LARGE'
  | 'EMPTY_FILE'
  | 'INVALID_FILE_PATH'
  | 'FILE_IO_ERROR'
  | 'INVALID_IPC_PAYLOAD'
  | 'UNAUTHORIZED_IPC';

/**
 * KilitDoc kriptografi çekirdeği için deterministik hata sınıfı.
 * Güvenlik gereği hata mesajları asla anahtar, salt, nonce veya düz metin parçası içermez.
 */
export class KilitDocError extends Error {
  public readonly code: KilitDocErrorCode;

  public constructor(code: KilitDocErrorCode, message: string) {
    super(message);
    this.name = 'KilitDocError';
    this.code = code;
    Object.setPrototypeOf(this, new.target.prototype);
  }
}

export function isKilitDocError(error: unknown): error is KilitDocError {
  return error instanceof KilitDocError;
}
