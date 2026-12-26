import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync, mkdirSync, writeFileSync, rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {fileURLToPath} from 'node:url';
import {spawnSync} from 'node:child_process';
import {createReport, normalizeReportForOutput} from '../src/scanner.js';
import {formatText, toMarkdown, toSarif} from '../src/reporters.js';

test('zero or invalid inspected counts cannot produce a complete rating', () => {
  for (const count of [0, undefined, null, -1, 1.5, NaN, Infinity, '1']) {
    const generated = createReport({findings: [], filesScanned: count});
    const normalized = normalizeReportForOutput({summary: {filesScanned: count, complete: true, score: 100, grade: 'A'}});
    for (const report of [generated, normalized]) {
      assert.deepEqual([report.summary.filesScanned, report.summary.complete, report.summary.score, report.summary.grade], [0, false, null, null]);
      assert.deepEqual(normalizeReportForOutput(report), report);
      assert.match(formatText(report), /Score unavailable/);
      assert.doesNotMatch(formatText(report), /Grade A|No findings matched/);
      assert.match(toMarkdown(report), /Score: \*\*Unavailable\*\*/);
      const props = toSarif(report).runs[0].properties;
      assert.deepEqual([props.score, props.filesScanned, props.scanComplete], [null, 0, false]);
    }
  }
});

test('a genuine score of zero still has a rating when a file was inspected', () => {
  const report = normalizeReportForOutput({summary: {filesScanned: 1, complete: true, score: 0, grade: 'F'}});
  assert.deepEqual([report.summary.complete, report.summary.score, report.summary.grade], [true, 0, 'F']);
  assert.match(formatText(report), /0\/100  Grade F/);
  assert.equal(toSarif(report).runs[0].properties.score, 0);
});

test('empty and unsupported-only benign inputs remain exit 2 in each report format', () => {
  const dir = mkdtempSync(join(tmpdir(), 'skillguard-zero-file-'));
  try {
    mkdirSync(join(dir, 'empty'));
    writeFileSync(join(dir, 'garden.bin'), 'A garden note.\n');
    const cli = fileURLToPath(new URL('../src/cli.js', import.meta.url));
    for (const input of ['empty', 'garden.bin']) {
      for (const format of ['text', 'markdown', 'json', 'sarif']) {
        const result = spawnSync(process.execPath, [cli, input, '--format', format, '--allow-skipped', '--fail-on', 'none', '--no-color'], {cwd: dir, encoding: 'utf8', timeout: 15000});
        assert.ifError(result.error);
        assert.equal(result.status, 2, result.stderr);
        if (format === 'json') {
          const {summary} = JSON.parse(result.stdout);
          assert.deepEqual([summary.filesScanned, summary.complete, summary.score, summary.grade], [0, false, null, null]);
        } else if (format === 'sarif') {
          const {properties} = JSON.parse(result.stdout).runs[0];
          assert.deepEqual([properties.filesScanned, properties.scanComplete, properties.score], [0, false, null]);
        } else {
          assert.match(result.stdout, /unavailable/i);
          assert.doesNotMatch(result.stdout, /100\/100|grade A|No findings matched/i);
        }
      }
    }
  } finally {
    rmSync(dir, {recursive: true, force: true});
  }
});
