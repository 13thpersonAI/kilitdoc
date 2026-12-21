import {
  contextBridge,
  ipcRenderer,
  webUtils,
  type IpcRendererEvent,
} from 'electron';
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
  type GenerateKeyfileResult,
  type InspectKdocRequest,
  type InspectKdocResult,
  type KilitDocBridge,
  type OperationProgress,
  type SelectFileRequest,
  type SelectFileResult,
  type SelectKeyfileResult,
  type SetContentProtectionRequest,
} from '../shared/ipc-types.js';

const api: KilitDocBridge = Object.freeze({
  getAppInfo: (): Promise<AppRuntimeInfo> =>
    ipcRenderer.invoke(IPC_CHANNELS.APP_GET_INFO) as Promise<AppRuntimeInfo>,

  selectFile: (request: SelectFileRequest): Promise<SelectFileResult> =>
    ipcRenderer.invoke(
      IPC_CHANNELS.SELECT_FILE,
      request,
    ) as Promise<SelectFileResult>,

  encryptFile: (request: EncryptFileRequest): Promise<EncryptFileResult> =>
    ipcRenderer.invoke(
      IPC_CHANNELS.ENCRYPT_FILE,
      request,
    ) as Promise<EncryptFileResult>,

  decryptFile: (request: DecryptFileRequest): Promise<DecryptFileResult> =>
    ipcRenderer.invoke(
      IPC_CHANNELS.DECRYPT_FILE,
      request,
    ) as Promise<DecryptFileResult>,

  copyKey: (request: CopyKeyRequest): Promise<CopyKeyResult> =>
    ipcRenderer.invoke(
      IPC_CHANNELS.COPY_KEY,
      request,
    ) as Promise<CopyKeyResult>,

  confirmKeyViewed: (
    request: ConfirmKeyViewedRequest,
  ): Promise<ConfirmKeyViewedResult> =>
    ipcRenderer.invoke(
      IPC_CHANNELS.CONFIRM_KEY_VIEWED,
      request,
    ) as Promise<ConfirmKeyViewedResult>,

  clearClipboard: (): Promise<ClearClipboardResult> =>
    ipcRenderer.invoke(
      IPC_CHANNELS.CLEAR_CLIPBOARD,
    ) as Promise<ClearClipboardResult>,

  onProgress: (
    listener: (progress: OperationProgress) => void,
  ): (() => void) => {
    if (typeof listener !== 'function') {
      throw new TypeError('İlerleme dinleyicisi bir fonksiyon olmalıdır.');
    }

    const wrappedListener = (
      _event: IpcRendererEvent,
      payload: OperationProgress,
    ): void => {
      listener(payload);
    };

    ipcRenderer.on(IPC_CHANNELS.PROGRESS, wrappedListener);
    return (): void => {
      ipcRenderer.removeListener(IPC_CHANNELS.PROGRESS, wrappedListener);
    };
  },

  getFilePathForDrop: (file: File): string => {
    if (!file || typeof file !== 'object') {
      return '';
    }
    const filePath = webUtils.getPathForFile(file);
    if (!filePath || typeof filePath !== 'string') {
      return '';
    }
    const approved = ipcRenderer.sendSync(
      IPC_CHANNELS.INTERNAL_REGISTER_DROPPED_FILE,
      filePath,
    ) as boolean;
    return approved === true ? filePath : '';
  },

  selectKeyfile: (): Promise<SelectKeyfileResult> =>
    ipcRenderer.invoke(
      IPC_CHANNELS.SELECT_KEYFILE,
    ) as Promise<SelectKeyfileResult>,

  generateKeyfile: (): Promise<GenerateKeyfileResult> =>
    ipcRenderer.invoke(
      IPC_CHANNELS.GENERATE_KEYFILE,
    ) as Promise<GenerateKeyfileResult>,

  inspectKdoc: (request: InspectKdocRequest): Promise<InspectKdocResult> =>
    ipcRenderer.invoke(
      IPC_CHANNELS.INSPECT_KDOC,
      request,
    ) as Promise<InspectKdocResult>,

  runSelfTest: (): Promise<CryptoSelfTestReport> =>
    ipcRenderer.invoke(
      IPC_CHANNELS.RUN_SELF_TEST,
    ) as Promise<CryptoSelfTestReport>,

  setContentProtection: (
    request: SetContentProtectionRequest,
  ): Promise<ContentProtectionState> =>
    ipcRenderer.invoke(
      IPC_CHANNELS.SET_CONTENT_PROTECTION,
      request,
    ) as Promise<ContentProtectionState>,

  getContentProtection: (): Promise<ContentProtectionState> =>
    ipcRenderer.invoke(
      IPC_CHANNELS.GET_CONTENT_PROTECTION,
    ) as Promise<ContentProtectionState>,
});

contextBridge.exposeInMainWorld('kilitdoc', api);
