import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { copyFileSync, mkdirSync, mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

const cli = fileURLToPath(new URL('../src/cli.js', import.meta.url));
const safeSkill = fileURLToPath(new URL('../examples/safe-skill/SKILL.md', import.meta.url));

function scan(directory) {
  return JSON.parse(execFileSync(process.execPath, [cli, directory, '--format', 'json'], {
    encoding: 'utf8',
    timeout: 10_000
  }));
}

test('the JSON summary is stable for repeated scans and equivalent safe checkouts', t => {
  const dirs = ['one', 'two'].map(label => {
    const root = mkdtempSync(join(tmpdir(), 'skillguard-summary-' + label + '-'));
    t.after(() => rmSync(root, { recursive: true, force: true }));
    const skill = join(root, 'safe-skill');
    mkdirSync(skill);
    copyFileSync(safeSkill, join(skill, 'SKILL.md'));
    return skill;
  });

  const first = scan(dirs[0]);
  const repeated = scan(dirs[0]);
  const relocated = scan(dirs[1]);
  assert.notEqual(first.root, relocated.root);
  assert.equal(first.summary.filesScanned, 1);
  assert.equal(first.summary.complete, true);
  assert.equal(first.summary.skipped, 0);
  assert.equal(first.summary.findings, 0);

  // Absolute roots and scan-time provenance are expected to vary.
  for (const report of [repeated, relocated]) {
    assert.deepEqual(report.summary, first.summary);
    assert.deepEqual(report.findings, first.findings);
    assert.deepEqual(report.skipped, first.skipped);
  }
});
