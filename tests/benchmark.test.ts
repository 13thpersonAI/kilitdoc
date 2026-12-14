import { monitorEventLoopDelay, performance } from 'node:perf_hooks';
import { afterAll, describe, expect, it } from 'vitest';
import {
  computeSha256Hex,
  decryptAes256Gcm,
  DEFAULT_ARGON2ID_PARAMS,
  deriveKeyArgon2id,
  encryptAes256Gcm,
  generateAccessKey,
  generateNonce,
  generateSalt,
  openKdoc,
  sealKdoc,
  stringToSensitiveBuffer,
  zeroize,
} from '../src/core/index';
import {
  create10MbSyntheticBuffer,
  create1MbSyntheticBuffer,
  create25MbSyntheticBuffer,
  ONE_MB_BYTES,
  writeTempSyntheticFile,
  type TempSyntheticFileHandle,
} from './helpers/syntheticData';

function round2(value: number): number {
  return Math.round(value * 100) / 100;
}

function mbPerSecond(bytes: number, durationMs: number): number {
  if (durationMs <= 0) {
    return 0;
  }
  const megabytes = bytes / ONE_MB_BYTES;
  return round2(megabytes / (durationMs / 1000));
}

describe('Faz 6 — Performans Kıyaslamaları ve Olay Döngüsü Tepkisellik Testleri', () => {
  const tempHandles: TempSyntheticFileHandle[] = [];

  afterAll(async () => {
    for (const handle of tempHandles) {
      await handle.cleanup();
    }
    tempHandles.length = 0;
  });

  it(
    'Argon2id (m=65536 KiB, t=3, p=1) çalışma süresini ölçer ve yapılandırılmış tablo olarak raporlar',
    async () => {
      const iterations = 3;
      const samplesMs: number[] = [];
      const keyBuf = stringToSensitiveBuffer(generateAccessKey().key);

      try {
        for (let i = 0; i < iterations; i += 1) {
          const salt = generateSalt();
          const start = performance.now();
          const derived = await deriveKeyArgon2id(
            keyBuf,
            salt,
            DEFAULT_ARGON2ID_PARAMS,
          );
          const elapsedMs = performance.now() - start;

          expect(derived.byteLength).toBe(32);
          zeroize(derived);
          samplesMs.push(elapsedMs);
        }
      } finally {
        zeroize(keyBuf);
      }

      const minMs = Math.min(...samplesMs);
      const maxMs = Math.max(...samplesMs);
      const avgMs =
        samplesMs.reduce((acc, current) => acc + current, 0) / samplesMs.length;

      const report = [
        {
          algorithm: 'Argon2id (node:crypto)',
          memoryKiB: DEFAULT_ARGON2ID_PARAMS.memoryKiB,
          iterations: DEFAULT_ARGON2ID_PARAMS.iterations,
          parallelism: DEFAULT_ARGON2ID_PARAMS.parallelism,
          runs: iterations,
          minMs: round2(minMs),
          avgMs: round2(avgMs),
          maxMs: round2(maxMs),
          targetBudget: '200-500 ms',
        },
      ];

      console.log('\n[KilitDoc Benchmark] Argon2id Maliyet Ölçümü:');
      console.table(report);

      // Gerçek KDF çalışması (atlatılmamış) ve makul üst sınır kontrolü
      expect(minMs).toBeGreaterThanOrEqual(20);
      expect(avgMs).toBeLessThan(3_000);
    },
    30_000,
  );

  it(
    '1 MB, 10 MB ve 25 MB sentetik dosyalar için şifreleme/çözme hızını (ms ve MB/s) ve SHA-256 bütünlüğünü doğrular',
    async () => {
      const datasets = [
        { label: '1 MB', buffer: create1MbSyntheticBuffer() },
        { label: '10 MB', buffer: create10MbSyntheticBuffer() },
        { label: '25 MB', buffer: create25MbSyntheticBuffer() },
      ] as const;

      // 25 MB sentetik yükün diskte geçici yaşam döngüsünü de doğrula (afterAll içinde silinir)
      const temp25Mb = await writeTempSyntheticFile(
        'sentetik-25mb.pdf',
        datasets[2].buffer,
      );
      tempHandles.push(temp25Mb);
      expect(temp25Mb.sizeBytes).toBe(25 * 1024 * 1024);

      const keyBuf = stringToSensitiveBuffer(generateAccessKey().key);
      const aesKey = await deriveKeyArgon2id(
        keyBuf,
        generateSalt(),
        DEFAULT_ARGON2ID_PARAMS,
      );
      const aad = Buffer.from('KDOC-BENCHMARK-AAD-54-BYTES-PADDING-000000000000000000');

      const rows: Array<{
        readonly size: string;
        readonly aesEncMs: number;
        readonly aesEncMBps: number;
        readonly aesDecMs: number;
        readonly aesDecMBps: number;
        readonly fullSealMs: number;
        readonly fullOpenMs: number;
        readonly fullSealMBps: number;
        readonly fullOpenMBps: number;
      }> = [];

      try {
        for (const item of datasets) {
          const originalSha = computeSha256Hex(item.buffer);

          // 1) Saf AES-256-GCM ham akış hızı
          const nonce = generateNonce();
          const tAesEnc0 = performance.now();
          const encrypted = encryptAes256Gcm(aesKey, item.buffer, aad, nonce);
          const aesEncMs = performance.now() - tAesEnc0;

          const tAesDec0 = performance.now();
          const decrypted = decryptAes256Gcm(
            aesKey,
            nonce,
            encrypted.ciphertext,
            encrypted.authTag,
            aad,
          );
          const aesDecMs = performance.now() - tAesDec0;
          expect(decrypted.byteLength).toBe(item.buffer.byteLength);

          // 2) Uçtan uca sealKdoc / openKdoc (Argon2id + AES-256-GCM + SHA-256)
          const tSeal0 = performance.now();
          const sealed = await sealKdoc(
            item.buffer,
            {
              originalName: `benchmark-${item.label.replace(' ', '')}.pdf`,
              extension: '.pdf',
              mimeType: 'application/pdf',
            },
            keyBuf,
            { kdf: DEFAULT_ARGON2ID_PARAMS },
          );
          const fullSealMs = performance.now() - tSeal0;

          const tOpen0 = performance.now();
          const opened = await openKdoc(sealed.container, keyBuf);
          const fullOpenMs = performance.now() - tOpen0;

          expect(opened.metadata.sha256).toBe(originalSha);
          expect(computeSha256Hex(opened.plaintext)).toBe(originalSha);

          rows.push({
            size: item.label,
            aesEncMs: round2(aesEncMs),
            aesEncMBps: mbPerSecond(item.buffer.byteLength, aesEncMs),
            aesDecMs: round2(aesDecMs),
            aesDecMBps: mbPerSecond(item.buffer.byteLength, aesDecMs),
            fullSealMs: round2(fullSealMs),
            fullOpenMs: round2(fullOpenMs),
            fullSealMBps: mbPerSecond(item.buffer.byteLength, fullSealMs),
            fullOpenMBps: mbPerSecond(item.buffer.byteLength, fullOpenMs),
          });
        }
      } finally {
        zeroize(keyBuf, aesKey);
      }

      console.log('\n[KilitDoc Benchmark] 1 MB / 10 MB / 25 MB Ölçekleme Sonuçları:');
      console.table(rows);

      // Regresyon üst sınırları (25 MB saf AES-GCM hızlı olmalı; tam seal/open makul sınırda)
      const row25Mb = rows[2];
      expect(row25Mb).toBeDefined();
      if (row25Mb) {
        expect(row25Mb.aesEncMs).toBeLessThan(1_500);
        expect(row25Mb.aesDecMs).toBeLessThan(1_500);
        expect(row25Mb.fullSealMs).toBeLessThan(5_000);
        expect(row25Mb.fullOpenMs).toBeLessThan(5_000);
      }
    },
    60_000,
  );

  it(
    'monitorEventLoopDelay ile asenkron sealKdoc/openKdoc (10 MB + Argon2id) sırasında ana iş parçacığının bloke olmadığını kanıtlar',
    async () => {
      const payload10Mb = create10MbSyntheticBuffer();
      const keyBuf = stringToSensitiveBuffer(generateAccessKey().key);

      const histogram = monitorEventLoopDelay({ resolution: 10 });
      let heartbeatTicks = 0;

      histogram.enable();
      const heartbeatTimer = setInterval(() => {
        heartbeatTicks += 1;
      }, 16);

      try {
        const sealed = await sealKdoc(
          payload10Mb,
          {
            originalName: 'event-loop-10mb.pdf',
            extension: '.pdf',
            mimeType: 'application/pdf',
          },
          keyBuf,
          { kdf: DEFAULT_ARGON2ID_PARAMS },
        );

        const opened = await openKdoc(sealed.container, keyBuf);
        expect(opened.plaintext.byteLength).toBe(payload10Mb.byteLength);
      } finally {
        clearInterval(heartbeatTimer);
        histogram.disable();
        zeroize(keyBuf);
      }

      const meanDelayMs = histogram.mean / 1e6;
      const p95DelayMs = histogram.percentile(95) / 1e6;
      const maxDelayMs = histogram.max / 1e6;

      console.log('\n[KilitDoc Benchmark] Olay Döngüsü (Event Loop) Tepkisellik Ölçümü:');
      console.table([
        {
          workload: '10 MB sealKdoc + openKdoc (Argon2id m=65536, t=3, p=1)',
          heartbeatTicks16ms: heartbeatTicks,
          meanDelayMs: round2(meanDelayMs),
          p95DelayMs: round2(p95DelayMs),
          maxDelayMs: round2(maxDelayMs),
        },
      ]);

      // Asenkron Argon2id threadpool üzerinde çalışırken 16ms kalp atışları kesintisiz tetiklenmeli
      expect(heartbeatTicks).toBeGreaterThanOrEqual(4);
      // Olay döngüsü p95 gecikmesi UI'yi dondurmayan makul sınırın altında kalmalı
      expect(p95DelayMs).toBeLessThan(150);
    },
    30_000,
  );
});
