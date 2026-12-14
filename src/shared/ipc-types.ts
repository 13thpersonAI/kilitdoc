export const IPC_CHANNELS = {
  APP_GET_INFO: 'kilitdoc:app-get-info',
} as const;

export interface AppRuntimeInfo {
  readonly appName: string;
  readonly version: string;
  readonly offlineOnly: true;
  readonly electronVersion: string;
  readonly nodeVersion: string;
  readonly platform: string;
  readonly isDev: boolean;
}

export interface KilitDocBridge {
  readonly getAppInfo: () => Promise<AppRuntimeInfo>;
}
