import { spawnSync } from 'node:child_process';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const currentDir = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(currentDir, '..');
const tscBin = path.resolve(rootDir, 'node_modules/typescript/bin/tsc');

const configs = ['tsconfig.json', 'tsconfig.main.json'];

for (const config of configs) {
  const result = spawnSync(process.execPath, [tscBin, '-p', config, '--noEmit'], {
    cwd: rootDir,
    stdio: 'inherit',
  });

  if (result.error) {
    process.stderr.write(`${String(result.error)}\n`);
    process.exit(1);
  }

  if (result.status !== 0) {
    process.exit(result.status ?? 1);
  }
}
