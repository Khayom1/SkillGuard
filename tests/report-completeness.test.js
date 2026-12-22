import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { copyFileSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

const cli = fileURLToPath(new URL('../src/cli.js', import.meta.url));
const safeSkill = fileURLToPath(new URL('../examples/safe-skill/SKILL.md', import.meta.url));

test('zero-findings text and Markdown distinguish complete from bounded benign scans', t => {
  const root = mkdtempSync(join(tmpdir(), 'skillguard-completeness-'));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const skill = join(root, 'safe-skill');
  mkdirSync(skill);
  copyFileSync(safeSkill, join(skill, 'SKILL.md'));
  writeFileSync(join(skill, 'README.md'), '# Notes\nA simple greeting.\n');
  for (const format of ['text', 'markdown']) {
    const scan = (...args) => spawnSync(process.execPath, [cli, skill, '--format', format, ...args],
      { encoding: 'utf8', timeout: 10_000 });
    const complete = scan();
    assert.equal(complete.status, 0, complete.stderr);
    assert.match(complete.stdout, /No findings matched SkillGuard rules\./);
    assert.doesNotMatch(complete.stdout, /This scan is incomplete\./);
    const partial = scan('--max-files', '1');
    assert.equal(partial.status, 2, partial.stderr);
    assert.match(partial.stdout, /No findings matched in the content inspected\. This scan is incomplete\./);
  }
});
