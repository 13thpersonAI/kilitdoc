import { spawn } from 'node:child_process';
import { createRequire } from 'node:module';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createServer } from 'vite';
import { buildMain } from './build-main.mjs';
import { buildOfflineDecryptor } from './build-offline-decryptor.mjs';

const currentDir = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(currentDir, '..');
const require = createRequire(import.meta.url);
const electronExecutable = require('electron');

async function startDev() {
  await buildOfflineDecryptor();
  await buildMain();

  const viteServer = await createServer({
    configFile: path.resolve(rootDir, 'vite.config.ts'),
  });
  await viteServer.listen();

  const address = viteServer.httpServer?.address();
  const port = typeof address === 'object' && address ? address.port : 5173;
  const devServerUrl = `http://127.0.0.1:${port}`;

  const child = spawn(String(electronExecutable), ['.'], {
    cwd: rootDir,
    stdio: 'inherit',
    env: {
      ...process.env,
      KILITDOC_DEV_SERVER_URL: devServerUrl,
    },
  });

  const cleanup = async (exitCode) => {
    await viteServer.close();
    process.exit(exitCode);
  };

  child.on('exit', (code) => {
    void cleanup(code ?? 0);
  });

  process.on('SIGINT', () => {
    child.kill('SIGTERM');
  });

  process.on('SIGTERM', () => {
    child.kill('SIGTERM');
  });
}

startDev().catch((error) => {
  process.stderr.write(`${String(error)}\n`);
  process.exit(1);
});
