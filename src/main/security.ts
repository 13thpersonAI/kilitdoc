import path from 'node:path';
import { fileURLToPath } from 'node:url';

export const PRODUCTION_CSP =
  "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none';";

const LOOPBACK_DEV_ORIGIN_PATTERN = /^http:\/\/127\.0\.0\.1:(\d{2,5})$/;
const ALLOWED_DATA_IMAGE_URL_PATTERN =
  /^data:image\/(?:png|jpeg|webp|svg\+xml)(?:;charset=utf-8)?(?:;base64)?,/i;

function normalizeComparablePath(filePath: string): string {
  const resolved = path.resolve(filePath);
  return process.platform === 'win32' ? resolved.toLowerCase() : resolved;
}

/**
 * Yerel `file://` URL'sini güvenli biçimde dosya yoluna dönüştürür.
 * Hostname içeren (`file://evil-host/share/...`) veya geçersiz URL'lerde `null` döner.
 */
export function normalizeFileUrlToPath(fileUrl: string): string | null {
  let parsed: URL;
  try {
    parsed = new URL(fileUrl);
  } catch {
    return null;
  }

  if (parsed.protocol !== 'file:') {
    return null;
  }

  // Hostname doluysa (ör. file://evil.server/share/x.html) UNC/SMB sızıntı riskidir.
  if (parsed.hostname.length > 0 && parsed.hostname.toLowerCase() !== 'localhost') {
    return null;
  }

  if (parsed.hostname.toLowerCase() === 'localhost' && process.platform === 'win32') {
    return null;
  }

  try {
    return fileURLToPath(parsed);
  } catch {
    return null;
  }
}

function isPathInsideDirectory(targetPath: string, directoryPath: string): boolean {
  const normalizedTarget = normalizeComparablePath(targetPath);
  const normalizedDir = normalizeComparablePath(directoryPath);
  const relative = path.relative(normalizedDir, normalizedTarget);

  if (relative.length === 0) {
    return false;
  }

  return (
    !relative.startsWith(`..${path.sep}`) &&
    relative !== '..' &&
    !relative.startsWith('../') &&
    !relative.startsWith('..\\') &&
    !path.isAbsolute(relative)
  );
}

export function resolveLoopbackDevOrigin(
  rawUrl: string | undefined,
  isPackaged: boolean,
): string | null {
  if (isPackaged || !rawUrl) {
    return null;
  }

  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return null;
  }

  const normalizedOrigin = parsed.origin;
  const match = LOOPBACK_DEV_ORIGIN_PATTERN.exec(normalizedOrigin);
  if (!match) {
    return null;
  }

  const port = Number(match[1]);
  if (!Number.isInteger(port) || port < 1024 || port > 65535) {
    return null;
  }

  return normalizedOrigin;
}

export function buildContentSecurityPolicy(devOrigin: string | null): string {
  if (!devOrigin) {
    return PRODUCTION_CSP;
  }

  const wsOrigin = devOrigin.replace('http://', 'ws://');
  return [
    "default-src 'none'",
    `script-src 'self' ${devOrigin} 'unsafe-inline'`,
    `style-src 'self' ${devOrigin} 'unsafe-inline'`,
    `img-src 'self' ${devOrigin} data:`,
    `font-src 'self' ${devOrigin}`,
    `connect-src ${devOrigin} ${wsOrigin}`,
    "object-src 'none'",
    "base-uri 'none'",
    "form-action 'none'",
    "frame-ancestors 'none'",
  ].join('; ') + ';';
}

export function isAllowedRequestUrl(
  requestUrl: string,
  devOrigin: string | null,
  allowedUiDir?: string | null,
): boolean {
  let parsed: URL;
  try {
    parsed = new URL(requestUrl);
  } catch {
    return false;
  }

  if (parsed.protocol === 'data:') {
    return ALLOWED_DATA_IMAGE_URL_PATTERN.test(requestUrl);
  }

  if (parsed.protocol === 'file:') {
    const filePath = normalizeFileUrlToPath(requestUrl);
    if (filePath === null) {
      return false;
    }
    if (allowedUiDir) {
      return isPathInsideDirectory(filePath, allowedUiDir);
    }
    return true;
  }

  if (!devOrigin) {
    return false;
  }

  if (parsed.protocol === 'devtools:') {
    return true;
  }

  const allowedWsOrigin = devOrigin.replace('http://', 'ws://');
  return parsed.origin === devOrigin || parsed.origin === allowedWsOrigin;
}

export function isAllowedNavigationUrl(
  targetUrl: string,
  devOrigin: string | null,
  allowedUiEntryUrl?: string | null,
): boolean {
  let parsed: URL;
  try {
    parsed = new URL(targetUrl);
  } catch {
    return false;
  }

  if (!devOrigin) {
    if (parsed.protocol !== 'file:') {
      return false;
    }
    const targetPath = normalizeFileUrlToPath(targetUrl);
    if (targetPath === null) {
      return false;
    }
    if (allowedUiEntryUrl) {
      const allowedPath = normalizeFileUrlToPath(allowedUiEntryUrl);
      if (allowedPath === null) {
        return false;
      }
      return (
        normalizeComparablePath(targetPath) ===
        normalizeComparablePath(allowedPath)
      );
    }
    return true;
  }

  return parsed.origin === devOrigin;
}

export function isTrustedSenderUrl(
  senderUrl: string,
  devOrigin: string | null,
  allowedUiEntryUrl?: string | null,
): boolean {
  if (!senderUrl) {
    return false;
  }

  return isAllowedNavigationUrl(senderUrl, devOrigin, allowedUiEntryUrl);
}
