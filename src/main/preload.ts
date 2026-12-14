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
  type CopyKeyRequest,
  type CopyKeyResult,
  type DecryptFileRequest,
  type DecryptFileResult,
  type EncryptFileRequest,
  type EncryptFileResult,
  type KilitDocBridge,
  type OperationProgress,
  type SelectFileRequest,
  type SelectFileResult,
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
    return webUtils.getPathForFile(file);
  },
});

contextBridge.exposeInMainWorld('kilitdoc', api);
