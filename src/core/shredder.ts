import crypto from 'node:crypto';
import { constants as fsConstants } from 'node:fs';
import fs from 'node:fs/promises';
import path from 'node:path';
import { KilitDocError } from './errors.js';
import { assertLocalSafeFilePath } from './fileHandler.js';

export interface SecureEraseOptions {
  /**
   * Üzerine yazma geçiş sayısı (1..7, varsayılan 2: CSPRNG rastgele + 0x00 sıfırlama).
   */
  readonly passes?: number;
}

export interface SecureEraseResult {
  readonly erased: true;
  readonly passes: number;
  readonly bytesOverwritten: number;
}

const WIPE_CHUNK_SIZE = 64 * 1024;
const DEFAULT_WIPE_PASSES = 2;
const MAX_WIPE_PASSES = 7;

/**
 * NIST SP 800-88 uyumlu çok-geçişli güvenli dosya imhası:
 * - UNC, ADS, sürücü-göreli, symlink ve dizinleri reddeder (`dev+ino` TOCTOU doğrulaması dahil).
 * - Önceki geçişlerde CSPRNG rastgele baytlar, son geçişte `0x00` yazarak her geçişte `fsync` yapar.
 * - `truncate(0)` + rastgele ada `rename` (dosya adı üst veri temizliği) + `unlink` uygular.
 */
export async function secureEraseFile(
  filePath: string,
  options: SecureEraseOptions = {},
): Promise<SecureEraseResult> {
  assertLocalSafeFilePath(filePath);
  const passes = options.passes ?? DEFAULT_WIPE_PASSES;
  if (!Number.isInteger(passes) || passes < 1 || passes > MAX_WIPE_PASSES) {
    throw new KilitDocError(
      'INVALID_FILE_PATH',
      `Güvenli imha geçiş sayısı 1..${MAX_WIPE_PASSES} arasında olmalıdır.`,
    );
  }

  const resolvedPath = path.resolve(filePath);
  let handle: fs.FileHandle | null = null;
  let renamedPath: string | null = null;

  try {
    const lstats = await fs.lstat(resolvedPath, { bigint: true });
    if (lstats.isSymbolicLink() || !lstats.isFile()) {
      throw new KilitDocError(
        'INVALID_FILE_PATH',
        'Güvenli imha yalnızca düzenli yerel dosyalara uygulanabilir.',
      );
    }

    const openFlags =
      fsConstants.O_RDWR |
      (process.platform !== 'win32' && typeof fsConstants.O_NOFOLLOW === 'number'
        ? fsConstants.O_NOFOLLOW
        : 0);
    handle = await fs.open(resolvedPath, openFlags);
    const fstats = await handle.stat({ bigint: true });
    if (
      !fstats.isFile() ||
      (lstats.ino !== 0n &&
        fstats.ino !== 0n &&
        (lstats.ino !== fstats.ino || lstats.dev !== fstats.dev))
    ) {
      throw new KilitDocError(
        'INVALID_FILE_PATH',
        'Dosya imha sırasında değiştirildi (TOCTOU koruması).',
      );
    }

    const totalSize = Number(fstats.size);
    const zeroChunk = Buffer.alloc(WIPE_CHUNK_SIZE, 0);

    for (let pass = 0; pass < passes; pass += 1) {
      const isFinalZeroPass = pass === passes - 1;
      let offset = 0;
      while (offset < totalSize) {
        const len = Math.min(WIPE_CHUNK_SIZE, totalSize - offset);
        if (isFinalZeroPass) {
          await handle.write(zeroChunk, 0, len, offset);
        } else {
          const randChunk = crypto.randomBytes(len);
          try {
            await handle.write(randChunk, 0, len, offset);
          } finally {
            randChunk.fill(0);
          }
        }
        offset += len;
      }
      await handle.sync();
    }

    await handle.truncate(0);
    await handle.sync();
    await handle.close();
    handle = null;

    const dir = path.dirname(resolvedPath);
    const randomName = `.wiped-${crypto.randomBytes(12).toString('hex')}`;
    renamedPath = path.join(dir, randomName);
    await fs.rename(resolvedPath, renamedPath);
    await fs.unlink(renamedPath);
    renamedPath = null;

    return {
      erased: true,
      passes,
      bytesOverwritten: totalSize,
    };
  } catch (err: unknown) {
    if (handle !== null) {
      await handle.close().catch(() => undefined);
    }
    if (renamedPath !== null) {
      await fs.unlink(renamedPath).catch(() => undefined);
    }
    if (err instanceof KilitDocError) {
      throw err;
    }
    throw new KilitDocError(
      'FILE_IO_ERROR',
      'Dosya güvenli biçimde imha edilemedi.',
    );
  }
}
