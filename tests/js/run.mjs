// Bundles the agent tests against the mock bridge and runs them (node tests/js/run.mjs).
import { build } from 'esbuild';
import { execFileSync } from 'node:child_process';
import path from 'node:path';
import fs from 'node:fs';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');
const outdir = path.join(root, 'build/tests');
fs.mkdirSync(outdir, { recursive: true });

await build({
  entryPoints: ['scenarios', 'boot', 'http2'].map(n => path.join(root, 'tests/js', n + '.mjs')),
  bundle: true, format: 'esm', platform: 'node', target: 'node18',
  outdir, outExtension: { '.js': '.mjs' }, logLevel: 'error',
  alias: { 'frida-java-bridge': path.join(root, 'tests/js/mock-bridge.mjs') }
});

let failed = false;
for (const n of ['scenarios', 'boot', 'http2']) {
  try {
    process.stdout.write(execFileSync(process.execPath, [path.join(outdir, n + '.mjs')], { encoding: 'utf8', timeout: 180000 }));
  } catch (e) {
    failed = true;
    process.stdout.write(String(e.stdout || ''));
    process.stderr.write(String(e.stderr || ''));
  }
}
process.exit(failed ? 1 : 0);
