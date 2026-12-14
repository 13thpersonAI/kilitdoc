import { contextBridge, ipcRenderer } from 'electron';
import {
  IPC_CHANNELS,
  type AppRuntimeInfo,
  type KilitDocBridge,
} from '../shared/ipc-types.js';

const api: KilitDocBridge = Object.freeze({
  getAppInfo: (): Promise<AppRuntimeInfo> =>
    ipcRenderer.invoke(IPC_CHANNELS.APP_GET_INFO) as Promise<AppRuntimeInfo>,
});

contextBridge.exposeInMainWorld('kilitdoc', api);
