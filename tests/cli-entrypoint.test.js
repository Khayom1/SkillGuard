import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtemp, rm, symlink } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { VERSION } from '../src/version.js';

const cli = new URL('../src/cli.js', import.meta.url);
const fixture = fileURLToPath(new URL('../examples/safe-skill', import.meta.url));
const node = (...args) => execFileSync(process.execPath, args, { encoding: 'utf8' });

test('the linked CLI prints its version and a complete example report', async t => {
  const dir = await mkdtemp(join(tmpdir(), 'skillguard bin '));
  t.after(() => rm(dir, { recursive: true, force: true }));

  // npm links the executable on POSIX. A directory junction exercises the
  // resolved path on Windows without requiring file symlink privileges.
  let entry;
  if (process.platform === 'win32') {
    await symlink(fileURLToPath(new URL('.', cli)), join(dir, 'src'), 'junction');
    entry = join(dir, 'src', 'cli.js');
  } else {
    entry = join(dir, 'skillguard');
    await symlink(fileURLToPath(cli), entry);
  }

  assert.equal(node(entry, '--version').trim(), VERSION);
  const { summary } = JSON.parse(node(entry, fixture, '--format', 'json'));
  assert.equal(summary.complete, true);
  assert.equal(summary.filesScanned, 1);
  assert.equal(summary.skipped, 0);
  assert.equal(summary.findings, 0);
});

test('importing the CLI does not start it or require a real argv path', () => {
  const source = `import { run } from ${JSON.stringify(cli.href)}; console.log(typeof run);`;
  const output = node('--input-type=module', '--eval', source, 'virtual-entry', '--version');
  assert.equal(output.trim(), 'function');
});
