import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { build } from 'esbuild';

const currentDir = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(currentDir, '..');
const entryPath = path.resolve(rootDir, 'src/ui/offline-decryptor/entry.ts');
const outFilePath = path.resolve(
  rootDir,
  'src/core/generated/offlineDecryptorBundle.ts',
);

const FORBIDDEN_BUNDLE_PATTERNS = [
  { name: 'http://', regex: /http:\/\//i },
  { name: 'https://', regex: /https:\/\//i },
  { name: 'fetch(', regex: /\bfetch\s*\(/i },
  { name: 'XMLHttpRequest', regex: /\bXMLHttpRequest\b/i },
  { name: 'WebSocket', regex: /\bWebSocket\b/i },
  { name: 'EventSource', regex: /\bEventSource\b/i },
  { name: 'sendBeacon', regex: /\bsendBeacon\b/i },
  { name: 'java' + 'script:', regex: new RegExp('\\bjava' + 'script\\s*:', 'i') },
  { name: 'vb' + 'script:', regex: new RegExp('\\bvb' + 'script\\s*:', 'i') },
  { name: 'eval(', regex: /\beval\s*\(/ },
  { name: 'new Function', regex: /\bnew\s+Function\b/ },
  { name: 'import(', regex: /\bimport\s*\(/ },
  { name: 'new Worker', regex: /\bnew\s+Worker\s*\(/ },
  { name: 'innerHTML', regex: /\binnerHTML\b/ },
  { name: 'outerHTML', regex: /\bouterHTML\b/ },
  { name: 'document.write(', regex: /\bdocument\.write\s*\(/ },
  { name: 'insertAdjacentHTML', regex: /\binsertAdjacentHTML\b/ },
  { name: 'localStorage', regex: /\blocalStorage\b/ },
  { name: 'sessionStorage', regex: /\bsessionStorage\b/ },
  { name: 'indexedDB', regex: /\bindexedDB\b/ },
  { name: 'document.cookie', regex: /\bdocument\.cookie\b/ },
];

export async function buildOfflineDecryptor() {
  const result = await build({
    entryPoints: [entryPath],
    bundle: true,
    platform: 'browser',
    format: 'iife',
    target: ['es2022', 'chrome100', 'safari16', 'firefox100'],
    minify: true,
    treeShaking: true,
    legalComments: 'none',
    sourcemap: false,
    write: false,
    logLevel: 'warning',
  });

  const output = result.outputFiles[0];
  if (!output) {
    throw new Error('Offline decryptor bundle uretilemedi.');
  }

  const bundledJs = output.text.trim();
  if (bundledJs.length === 0) {
    throw new Error('Offline decryptor bundle bos cikti.');
  }

  for (const rule of FORBIDDEN_BUNDLE_PATTERNS) {
    if (rule.regex.test(bundledJs)) {
      throw new Error(
        `Offline decryptor bundle guvenlik denetiminden gecemedi: yasakli desen bulundu (${rule.name}).`,
      );
    }
  }

  const escapedForInlineScript = bundledJs
    .replace(/<\/script/gi, '<\\/script')
    .replace(/<!--/g, '<\\!--')
    .replace(/-->/g, '--\\>')
    .replace(/\u2028/g, '\\u2028')
    .replace(/\u2029/g, '\\u2029');

  const generatedTs = [
    '// Bu dosya scripts/build-offline-decryptor.mjs tarafindan otomatik uretilir.',
    '// Manuel duzenleme yapmayin; kaynak kod src/ui/offline-decryptor/ altindadir.',
    `export const OFFLINE_DECRYPTOR_SCRIPT: string = ${JSON.stringify(escapedForInlineScript)};`,
    '',
  ].join('\n');

  fs.mkdirSync(path.dirname(outFilePath), { recursive: true });
  const existing = fs.existsSync(outFilePath)
    ? fs.readFileSync(outFilePath, 'utf8')
    : null;
  if (existing !== generatedTs) {
    fs.writeFileSync(outFilePath, generatedTs, 'utf8');
  }

  return {
    outFilePath,
    byteLength: Buffer.byteLength(escapedForInlineScript, 'utf8'),
  };
}

if (
  process.argv[1] &&
  path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)
) {
  buildOfflineDecryptor()
    .then((info) => {
      process.stdout.write(
        `Offline decryptor bundle hazir: ${path.relative(rootDir, info.outFilePath)} (${info.byteLength} bayt)\n`,
      );
    })
    .catch((error) => {
      process.stderr.write(`${String(error)}\n`);
      process.exit(1);
    });
}
