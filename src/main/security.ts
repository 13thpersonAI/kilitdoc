export const PRODUCTION_CSP =
  "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none';";

const LOOPBACK_DEV_ORIGIN_PATTERN = /^http:\/\/127\.0\.0\.1:(\d{2,5})$/;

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
): boolean {
  let parsed: URL;
  try {
    parsed = new URL(requestUrl);
  } catch {
    return false;
  }

  if (parsed.protocol === 'file:' || parsed.protocol === 'data:') {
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
): boolean {
  let parsed: URL;
  try {
    parsed = new URL(targetUrl);
  } catch {
    return false;
  }

  if (!devOrigin) {
    return parsed.protocol === 'file:';
  }

  return parsed.origin === devOrigin;
}

export function isTrustedSenderUrl(
  senderUrl: string,
  devOrigin: string | null,
): boolean {
  if (!senderUrl) {
    return false;
  }

  return isAllowedNavigationUrl(senderUrl, devOrigin);
}
