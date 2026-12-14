export const IPC_CHANNELS = {
  APP_GET_INFO: 'kilitdoc:app-get-info',
  SELECT_FILE: 'kilitdoc:select-file',
  ENCRYPT_FILE: 'kilitdoc:encrypt-file',
  DECRYPT_FILE: 'kilitdoc:decrypt-file',
  COPY_KEY: 'kilitdoc:copy-key',
  CONFIRM_KEY_VIEWED: 'kilitdoc:confirm-key-viewed',
  CLEAR_CLIPBOARD: 'kilitdoc:clear-clipboard',
  PROGRESS: 'kilitdoc:progress',
} as const;

export type IpcChannelName = (typeof IPC_CHANNELS)[keyof typeof IPC_CHANNELS];

export type IpcAlphabetProfileId =
  | 'readable-safe'
  | 'alphanumeric'
  | 'extended-safe'
  | 'full-symbol';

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
}
