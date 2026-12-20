import path from 'node:path';
import {
  app,
  BrowserWindow,
  clipboard,
  dialog,
  ipcMain,
  session,
} from 'electron';
import { ViewOnceKeyManager } from '../core/index.js';
import {
  ClipboardGuard,
  createElectronClipboardAdapter,
} from './clipboardGuard.js';
import { registerIpcHandlers } from './ipc.js';
import { RateLimiter } from './rateLimiter.js';
import {
  buildContentSecurityPolicy,
  isAllowedNavigationUrl,
  isAllowedRequestUrl,
  resolveLoopbackDevOrigin,
} from './security.js';

let mainWindow: BrowserWindow | null = null;
let contentProtectionEnabled = true;
const viewOnceManager = new ViewOnceKeyManager();
const decryptRateLimiter = new RateLimiter();
const clipboardGuard = new ClipboardGuard(
  createElectronClipboardAdapter(clipboard),
);

function cleanupSensitiveMemoryAndClipboard(): void {
  viewOnceManager.destroyAll();
  decryptRateLimiter.clearAll();
  void clipboardGuard.clearNow();
}

function getDevOrigin(): string | null {
  return resolveLoopbackDevOrigin(
    process.env['KILITDOC_DEV_SERVER_URL'],
    app.isPackaged,
  );
}

function setupNetworkIsolationAndCsp(devOrigin: string | null): void {
  const defaultSession = session.defaultSession;
  const cspHeaderValue = buildContentSecurityPolicy(devOrigin);

  defaultSession.setPermissionRequestHandler(
    (_webContents, _permission, callback) => {
      callback(false);
    },
  );

  defaultSession.setPermissionCheckHandler(() => false);

  defaultSession.webRequest.onBeforeRequest((details, callback) => {
    if (isAllowedRequestUrl(details.url, devOrigin)) {
      callback({ cancel: false });
      return;
    }

    callback({ cancel: true });
  });

  defaultSession.webRequest.onHeadersReceived((details, callback) => {
    const filteredHeaders: Record<string, string[]> = {};
    const existingHeaders = details.responseHeaders ?? {};

    for (const [headerName, headerValue] of Object.entries(existingHeaders)) {
      if (headerName.toLowerCase() !== 'content-security-policy') {
        filteredHeaders[headerName] = headerValue;
      }
    }

    filteredHeaders['Content-Security-Policy'] = [cspHeaderValue];
    callback({ responseHeaders: filteredHeaders });
  });
}

function createMainWindow(devOrigin: string | null): BrowserWindow {
  const appPath = app.getAppPath();
  const preloadPath = path.join(appPath, 'dist', 'main', 'preload.cjs');

  const window = new BrowserWindow({
    width: 1080,
    height: 760,
    minWidth: 960,
    minHeight: 680,
    show: false,
    title: 'KilitDoc — Yerel Güvenli Belge Şifreleme',
    backgroundColor: '#09090b',
    autoHideMenuBar: true,
    webPreferences: {
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true,
      webSecurity: true,
      allowRunningInsecureContent: false,
      webviewTag: false,
      spellcheck: false,
      preload: preloadPath,
    },
  });

  window.setContentProtection(contentProtectionEnabled);

  window.webContents.setWindowOpenHandler(() => ({ action: 'deny' }));

  window.webContents.on('will-navigate', (event, targetUrl) => {
    if (!isAllowedNavigationUrl(targetUrl, devOrigin)) {
      event.preventDefault();
    }
  });

  window.once('ready-to-show', () => {
    window.show();
  });

  window.on('closed', () => {
    cleanupSensitiveMemoryAndClipboard();
    if (mainWindow === window) {
      mainWindow = null;
    }
  });

  if (devOrigin) {
    void window.loadURL(devOrigin);
  } else {
    const uiEntryPath = path.join(appPath, 'dist', 'ui', 'index.html');
    void window.loadFile(uiEntryPath);
  }

  return window;
}

app.on('web-contents-created', (_event, contents) => {
  contents.setWindowOpenHandler(() => ({ action: 'deny' }));
  contents.on('will-attach-webview', (attachEvent) => {
    attachEvent.preventDefault();
  });
});

app.on('before-quit', () => {
  cleanupSensitiveMemoryAndClipboard();
});

const hasSingleInstanceLock = app.requestSingleInstanceLock();

if (!hasSingleInstanceLock) {
  app.quit();
} else {
  app.on('second-instance', () => {
    if (!mainWindow) {
      return;
    }
    if (mainWindow.isMinimized()) {
      mainWindow.restore();
    }
    mainWindow.focus();
  });

  void app.whenReady().then(() => {
    const devOrigin = getDevOrigin();
    setupNetworkIsolationAndCsp(devOrigin);
    registerIpcHandlers({
      ipcMain,
      dialog,
      app,
      devOrigin,
      viewOnceManager,
      clipboardGuard,
      rateLimiter: decryptRateLimiter,
      contentProtection: {
        getEnabled: () => contentProtectionEnabled,
        setEnabled: (enabled: boolean) => {
          contentProtectionEnabled = enabled;
          if (mainWindow && !mainWindow.isDestroyed()) {
            mainWindow.setContentProtection(enabled);
          }
          return contentProtectionEnabled;
        },
      },
      getMainWindow: () => mainWindow,
    });
    mainWindow = createMainWindow(devOrigin);

    app.on('activate', () => {
      if (BrowserWindow.getAllWindows().length === 0) {
        mainWindow = createMainWindow(devOrigin);
      }
    });
  });

  app.on('window-all-closed', () => {
    cleanupSensitiveMemoryAndClipboard();
    if (process.platform !== 'darwin') {
      app.quit();
    }
  });
}
