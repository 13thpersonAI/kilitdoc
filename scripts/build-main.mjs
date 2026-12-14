import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { build } from 'esbuild';

const currentDir = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(currentDir, '..');
const outDir = path.resolve(rootDir, 'dist/main');

export async function buildMain() {
  fs.rmSync(outDir, { recursive: true, force: true });
  fs.mkdirSync(outDir, { recursive: true });

  const sharedOptions = {
    bundle: true,
    platform: 'node',
    format: 'cjs',
    target: 'node24',
    external: ['electron'],
    sourcemap: false,
    logLevel: 'info',
  };

  await Promise.all([
    build({
      ...sharedOptions,
      entryPoints: [path.resolve(rootDir, 'src/main/index.ts')],
      outfile: path.resolve(outDir, 'index.cjs'),
    }),
    build({
      ...sharedOptions,
      entryPoints: [path.resolve(rootDir, 'src/main/preload.ts')],
      outfile: path.resolve(outDir, 'preload.cjs'),
    }),
  ]);
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  buildMain().catch((error) => {
    process.stderr.write(`${String(error)}\n`);
    process.exit(1);
  });
}
