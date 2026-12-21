export const IPC_CHANNELS = {
  APP_GET_INFO: 'kilitdoc:app-get-info',
  SELECT_FILE: 'kilitdoc:select-file',
  ENCRYPT_FILE: 'kilitdoc:encrypt-file',
  DECRYPT_FILE: 'kilitdoc:decrypt-file',
  COPY_KEY: 'kilitdoc:copy-key',
  CONFIRM_KEY_VIEWED: 'kilitdoc:confirm-key-viewed',
  CLEAR_CLIPBOARD: 'kilitdoc:clear-clipboard',
  PROGRESS: 'kilitdoc:progress',
  SELECT_KEYFILE: 'kilitdoc:select-keyfile',
  GENERATE_KEYFILE: 'kilitdoc:generate-keyfile',
  INSPECT_KDOC: 'kilitdoc:inspect-kdoc',
  RUN_SELF_TEST: 'kilitdoc:run-self-test',
  SET_CONTENT_PROTECTION: 'kilitdoc:set-content-protection',
  GET_CONTENT_PROTECTION: 'kilitdoc:get-content-protection',
  INTERNAL_REGISTER_DROPPED_FILE: 'kilitdoc:internal-register-dropped-file',
} as const;

export type IpcChannelName = (typeof IPC_CHANNELS)[keyof typeof IPC_CHANNELS];

export type IpcAlphabetProfileId =
  | 'readable-safe'
  | 'alphanumeric'
  | 'extended-safe'
  | 'full-symbol';

export type IpcSecurityProfile = 'standard' | 'high' | 'paranoid';

export type IpcCipherMode =
  | 'aes-256-gcm'
  | 'cascade-aes-chacha'
  | 'xchacha20-poly1305'
  | 'cascade-aes-xchacha';

export type SelectFileMode = 'encrypt' | 'decrypt';

export type EncryptOutputFormat = 'kdoc' | 'kdoc-html';

export type OperationStage =
  | 'reading'
  | 'deriving-key'
  | 'encrypting'
  | 'decrypting'
  | 'writing'
  | 'done';

export interface AppRuntimeInfo {
  readonly appName: string;
  readonly version: string;
  readonly offlineOnly: true;
  readonly electronVersion: string;
  readonly nodeVersion: string;
  readonly platform: string;
  readonly isDev: boolean;
}

export interface SelectFileRequest {
  readonly mode: SelectFileMode;
}

export type SelectFileResult =
  | {
      readonly canceled: true;
    }
  | {
      readonly canceled: false;
      readonly filePath: string;
      readonly name: string;
      readonly size: number;
      readonly ext: string;
      readonly mimeType: string;
    };

export interface EncryptFileRequest {
  readonly inputPath: string;
  readonly keyLength: number;
  readonly alphabetProfile: IpcAlphabetProfileId;
  readonly anonymousOutputName: boolean;
  readonly outputFormat?: EncryptOutputFormat;
  readonly operationId?: string;
  readonly securityProfile?: IpcSecurityProfile;
  readonly cipherMode?: IpcCipherMode;
  readonly enablePadding?: boolean;
  readonly keyfilePath?: string;
}

export type EncryptFileResult =
  | {
      readonly canceled: true;
    }
  | {
      readonly canceled: false;
      readonly operationId: string;
      readonly sessionId: string;
      readonly oneTimeKey: string;
      readonly entropyBits: number;
      readonly keyLength: number;
      readonly alphabetProfile: IpcAlphabetProfileId;
      readonly outputFormat: EncryptOutputFormat;
      readonly securityProfile: IpcSecurityProfile;
      readonly cipherMode: IpcCipherMode;
      readonly isPadded: boolean;
      readonly usedKeyfile: boolean;
      readonly outputPath: string;
      readonly outputFileName: string;
      readonly outputSize: number;
      readonly originalName: string;
      readonly originalSize: number;
      readonly sha256: string;
    };

export interface DecryptFileRequest {
  readonly inputPath: string;
  readonly accessKey: string;
  readonly operationId?: string;
  readonly keyfilePath?: string;
}

export type DecryptFileResult =
  | {
      readonly canceled: true;
    }
  | {
      readonly canceled: false;
      readonly operationId: string;
      readonly outputPath: string;
      readonly outputFileName: string;
      readonly originalName: string;
      readonly size: number;
      readonly ext: string;
      readonly mimeType: string;
      readonly sha256: string;
      readonly createdAt: string;
    };

export interface CopyKeyRequest {
  readonly sessionId: string;
  readonly autoClearSeconds?: number;
}

export interface CopyKeyResult {
  readonly copied: true;
  readonly autoClearSeconds: number;
  readonly expiresAt: number;
}

export interface ConfirmKeyViewedRequest {
  readonly sessionId: string;
}

export interface ConfirmKeyViewedResult {
  readonly destroyed: boolean;
}

export interface ClearClipboardResult {
  readonly cleared: boolean;
}

export interface OperationProgress {
  readonly operationId: string;
  readonly mode: SelectFileMode;
  readonly stage: OperationStage;
  readonly percent: number;
}

export type SelectKeyfileResult =
  | {
      readonly canceled: true;
    }
  | {
      readonly canceled: false;
      readonly filePath: string;
      readonly name: string;
      readonly size: number;
    };

export type GenerateKeyfileResult =
  | {
      readonly canceled: true;
    }
  | {
      readonly canceled: false;
      readonly filePath: string;
      readonly name: string;
      readonly size: number;
    };

export interface InspectKdocRequest {
  readonly inputPath: string;
}

export interface InspectKdocResult {
  readonly version: 1 | 2 | 3;
  readonly cipherMode: IpcCipherMode;
  readonly securityProfile: IpcSecurityProfile | 'custom';
  readonly memoryKiB: number;
  readonly iterations: number;
  readonly parallelism: number;
  readonly requiresKeyfile: boolean;
  readonly isPadded: boolean;
  readonly totalSize: number;
  readonly sourceFormat: 'kdoc' | 'kdoc-html';
}

export interface CryptoSelfTestItem {
  readonly id: string;
  readonly name: string;
  readonly passed: boolean;
  readonly durationMs: number;
  readonly detail: string;
}

export interface CryptoSelfTestReport {
  readonly passed: boolean;
  readonly totalDurationMs: number;
  readonly timestamp: string;
  readonly checks: ReadonlyArray<CryptoSelfTestItem>;
}

export interface SetContentProtectionRequest {
  readonly enabled: boolean;
}

export interface ContentProtectionState {
  readonly enabled: boolean;
}

export interface KilitDocBridge {
  readonly getAppInfo: () => Promise<AppRuntimeInfo>;
  readonly selectFile: (request: SelectFileRequest) => Promise<SelectFileResult>;
  readonly encryptFile: (request: EncryptFileRequest) => Promise<EncryptFileResult>;
  readonly decryptFile: (request: DecryptFileRequest) => Promise<DecryptFileResult>;
  readonly copyKey: (request: CopyKeyRequest) => Promise<CopyKeyResult>;
  readonly confirmKeyViewed: (
    request: ConfirmKeyViewedRequest,
  ) => Promise<ConfirmKeyViewedResult>;
  readonly clearClipboard: () => Promise<ClearClipboardResult>;
  readonly onProgress: (
    listener: (progress: OperationProgress) => void,
  ) => () => void;
  readonly getFilePathForDrop: (file: File) => string;
  readonly selectKeyfile: () => Promise<SelectKeyfileResult>;
  readonly generateKeyfile: () => Promise<GenerateKeyfileResult>;
  readonly inspectKdoc: (
    request: InspectKdocRequest,
  ) => Promise<InspectKdocResult>;
  readonly runSelfTest: () => Promise<CryptoSelfTestReport>;
  readonly setContentProtection: (
    request: SetContentProtectionRequest,
  ) => Promise<ContentProtectionState>;
  readonly getContentProtection: () => Promise<ContentProtectionState>;
}
