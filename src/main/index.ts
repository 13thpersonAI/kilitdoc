import path from 'node:path';
import { pathToFileURL } from 'node:url';
import {
  app,
  BrowserWindow,
  clipboard,
  dialog,
  ipcMain,
  Menu,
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
  detectDangerousRuntimeFlags,
  isAllowedNavigationUrl,
  isAllowedRequestUrl,
  PRODUCTION_DNS_LOCK_SWITCH,
  resolveLoopbackDevOrigin,
} from './security.js';

let mainWindow: BrowserWindow | null = null;
let currentDevOrigin: string | null = null;
let currentUiEntryUrl: string | null = null;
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
  if (app.isReady()) {
    void session.defaultSession.clearCache().catch(() => undefined);
    void session.defaultSession.clearStorageData().catch(() => undefined);
  }
}

function getDevOrigin(): string | null {
  return resolveLoopbackDevOrigin(
    process.env['KILITDOC_DEV_SERVER_URL'],
    app.isPackaged,
  );
}

function setupNetworkIsolationAndCsp(
  devOrigin: string | null,
  allowedUiDir: string,
): void {
  const defaultSession = session.defaultSession;
  const cspHeaderValue = buildContentSecurityPolicy(devOrigin);

  defaultSession.setPermissionRequestHandler(
    (_webContents, _permission, callback) => {
      callback(false);
    },
  );

  defaultSession.setPermissionCheckHandler(() => false);
  defaultSession.setDevicePermissionHandler(() => false);
  defaultSession.setCertificateVerifyProc((_request, callback) => {
    callback(-2);
  });
  defaultSession.on('will-download', (_event, item) => {
    item.cancel();
  });
  void defaultSession.clearCache().catch(() => undefined);
  void defaultSession.clearStorageData().catch(() => undefined);

  defaultSession.webRequest.onBeforeRequest((details, callback) => {
    if (isAllowedRequestUrl(details.url, devOrigin, allowedUiDir)) {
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

function createMainWindow(
  devOrigin: string | null,
  uiDir: string,
  uiEntryUrl: string,
): BrowserWindow {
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
      navigateOnDragDrop: false,
      devTools: devOrigin !== null,
      spellcheck: false,
      preload: preloadPath,
    },
  });

  window.setContentProtection(contentProtectionEnabled);

  window.webContents.setWindowOpenHandler(() => ({ action: 'deny' }));

  window.webContents.on('will-navigate', (event, targetUrl) => {
    if (!isAllowedNavigationUrl(targetUrl, devOrigin, uiEntryUrl)) {
      event.preventDefault();
    }
  });

  window.webContents.on('will-redirect', (event, targetUrl) => {
    if (!isAllowedNavigationUrl(targetUrl, devOrigin, uiEntryUrl)) {
      event.preventDefault();
    }
  });

  window.webContents.on('will-frame-navigate', (details) => {
    if (!isAllowedNavigationUrl(details.url, devOrigin, uiEntryUrl)) {
      details.preventDefault();
    }
  });

  if (devOrigin === null) {
    window.webContents.on('context-menu', (event) => {
      event.preventDefault();
    });
    window.webContents.on('before-input-event', (event, input) => {
      if (input.type !== 'keyDown') {
        return;
      }
      const key = input.key.toLowerCase();
      const ctrlOrMeta = input.control || input.meta;
      const isBlockedFunctionKey = key === 'f12' || key === 'f5';
      const isBlockedDevtoolsShortcut =
        ctrlOrMeta && input.shift && (key === 'i' || key === 'j' || key === 'c');
      const isBlockedReloadOrSource =
        ctrlOrMeta && (key === 'r' || key === 'u');
      if (
        isBlockedFunctionKey ||
        isBlockedDevtoolsShortcut ||
        isBlockedReloadOrSource
      ) {
        event.preventDefault();
      }
    });
  }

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
    const uiEntryPath = path.join(uiDir, 'index.html');
    void window.loadFile(uiEntryPath);
  }

  return window;
}

app.on('web-contents-created', (_event, contents) => {
  contents.setWindowOpenHandler(() => ({ action: 'deny' }));
  contents.on('will-attach-webview', (attachEvent) => {
    attachEvent.preventDefault();
  });
  contents.on('will-navigate', (navEvent, targetUrl) => {
    if (!isAllowedNavigationUrl(targetUrl, currentDevOrigin, currentUiEntryUrl)) {
      navEvent.preventDefault();
    }
  });
  contents.on('will-redirect', (redirectEvent, targetUrl) => {
    if (!isAllowedNavigationUrl(targetUrl, currentDevOrigin, currentUiEntryUrl)) {
      redirectEvent.preventDefault();
    }
  });
  contents.on('will-frame-navigate', (details) => {
    if (!isAllowedNavigationUrl(details.url, currentDevOrigin, currentUiEntryUrl)) {
      details.preventDefault();
    }
  });
});

app.on('before-quit', () => {
  cleanupSensitiveMemoryAndClipboard();
});

app.on('will-quit', () => {
  if (clipboardGuard.isArmed) {
    clipboard.clear();
  }
});

if (
  app.isPackaged &&
  detectDangerousRuntimeFlags(process.argv, process.env, true).length > 0
) {
  app.exit(1);
}

if (getDevOrigin() === null) {
  app.commandLine.appendSwitch(
    'host-resolver-rules',
    PRODUCTION_DNS_LOCK_SWITCH,
  );
}

app.enableSandbox();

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
    const uiDir = path.join(app.getAppPath(), 'dist', 'ui');
    const uiEntryUrl = pathToFileURL(path.join(uiDir, 'index.html')).href;
    currentDevOrigin = devOrigin;
    currentUiEntryUrl = uiEntryUrl;

    if (devOrigin === null) {
      Menu.setApplicationMenu(null);
    }

    setupNetworkIsolationAndCsp(devOrigin, uiDir);
    registerIpcHandlers({
      ipcMain,
      dialog,
      app,
      devOrigin,
      allowedUiEntryUrl: uiEntryUrl,
      enforceApprovedPaths: true,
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
    mainWindow = createMainWindow(devOrigin, uiDir, uiEntryUrl);

    app.on('activate', () => {
      if (BrowserWindow.getAllWindows().length === 0) {
        mainWindow = createMainWindow(devOrigin, uiDir, uiEntryUrl);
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
