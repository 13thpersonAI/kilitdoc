import crypto from 'node:crypto';
import { describe, expect, it } from 'vitest';
import {
  buildContentSecurityPolicy,
  isAllowedNavigationUrl,
  isAllowedRequestUrl,
  isTrustedSenderUrl,
  PRODUCTION_CSP,
  resolveLoopbackDevOrigin,
} from '../src/main/security';

describe('Faz 1 duman ve güvenlik sertleştirme testleri', () => {
  it('Node.js v24 yerleşik node:crypto ilkellerine (CSPRNG, AES-256-GCM, Argon2) erişebilir', () => {
    const salt = crypto.randomBytes(16);
    const nonce = crypto.randomBytes(12);
    expect(salt.byteLength).toBe(16);
    expect(nonce.byteLength).toBe(12);
    expect(typeof crypto.argon2).toBe('function');
    expect(typeof crypto.createCipheriv).toBe('function');
  });

  it('üretim CSP başlığı kanonik katı politikayı birebir uygular', () => {
    expect(buildContentSecurityPolicy(null)).toBe(PRODUCTION_CSP);
    expect(PRODUCTION_CSP).toContain("default-src 'none'");
    expect(PRODUCTION_CSP).toContain("connect-src 'none'");
    expect(PRODUCTION_CSP).toContain("frame-ancestors 'none'");
  });

  it('üretimde tüm dış ağ isteklerini reddeder ve yalnızca yerel file:// protokolüne izin verir', () => {
    expect(isAllowedRequestUrl('file:///C:/app/dist/ui/index.html', null)).toBe(true);
    expect(isAllowedRequestUrl('https://example.com/script.js', null)).toBe(false);
    expect(isAllowedRequestUrl('http://127.0.0.1:5173/', null)).toBe(false);
    expect(isAllowedRequestUrl('wss://telemetry.invalid/socket', null)).toBe(false);
  });

  it('geliştirmede yalnızca 127.0.0.1 loopback origin kabul eder, paketli modda reddeder', () => {
    expect(resolveLoopbackDevOrigin('http://127.0.0.1:5173', false)).toBe(
      'http://127.0.0.1:5173',
    );
    expect(resolveLoopbackDevOrigin('http://127.0.0.1:5173', true)).toBeNull();
    expect(resolveLoopbackDevOrigin('http://localhost:5173', false)).toBeNull();
    expect(resolveLoopbackDevOrigin('https://evil.example:5173', false)).toBeNull();
  });

  it('dış navigasyonları ve yetkisiz IPC göndericilerini engeller', () => {
    expect(isAllowedNavigationUrl('https://example.com', null)).toBe(false);
    expect(isAllowedNavigationUrl('file:///C:/app/dist/ui/index.html', null)).toBe(true);
    expect(isTrustedSenderUrl('https://example.com', null)).toBe(false);
    expect(isTrustedSenderUrl('file:///C:/app/dist/ui/index.html', null)).toBe(true);
    expect(isTrustedSenderUrl('http://127.0.0.1:5173/', 'http://127.0.0.1:5173')).toBe(
      true,
    );
  });
});
