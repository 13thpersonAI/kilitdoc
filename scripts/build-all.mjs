import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { build as viteBuild } from 'vite';
import { buildMain } from './build-main.mjs';
import { buildOfflineDecryptor } from './build-offline-decryptor.mjs';

const currentDir = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(currentDir, '..');

async function buildAll() {
  await buildOfflineDecryptor();
  await buildMain();
  await viteBuild({
    configFile: path.resolve(rootDir, 'vite.config.ts'),
  });
}

buildAll().catch((error) => {
  process.stderr.write(`${String(error)}\n`);
  process.exit(1);
});
