import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { buildProvenance, readLocalGitRevision } from '../src/provenance.js';
import { createReport } from '../src/scanner.js';
import { formatText, toMarkdown, toSarif } from '../src/reporters.js';
import { createReport } from '../src/scanner.js';
import { formatText, toMarkdown, toSarif } from '../src/reporters.js';

test('reads a local git HEAD without invoking git', async () => {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), 'skillguard-git-'));
  const git = path.join(root, '.git');
  const commit = 'a'.repeat(40);
  await fs.mkdir(path.join(git, 'refs', 'heads'), { recursive: true });
  await fs.writeFile(path.join(git, 'HEAD'), 'ref: refs/heads/main\n');
  await fs.writeFile(path.join(git, 'refs', 'heads', 'main'), `${commit}\n`);
  const revision = await readLocalGitRevision(root);
  assert.equal(revision.commit, commit);
  assert.equal(revision.ref, 'refs/heads/main');
  assert.equal(revision.source, 'local-git');

  const outside = path.join(git, 'refs', 'heads', '..', '..', '..', 'secret');
  await fs.writeFile(path.join(git, 'HEAD'), `ref: ${path.relative(git, outside)}\n`);
  const rejected = await readLocalGitRevision(root);
  assert.equal(rejected, null);
});

test('records scanner version and inspected-text hashes', async () => {
  const provenance = await buildProvenance({
    roots: [],
    files: [{ filePath: 'skill/SKILL.md', content: 'hello' }]
  });
  assert.equal(typeof provenance.scannerVersion, 'string');
  assert.equal(provenance.contentHashes.length, 1);
  assert.equal(provenance.contentHashes[0].sha256.length, 64);
  assert.match(provenance.notes.join(' '), /not a safety certification/i);
});


test('redacts recognized credentials from provenance paths', async () => {
  const token = 'ghp_' + 'Q'.repeat(36);
  const provenance = await buildProvenance({
    roots: [],
    files: [{ filePath: 'skills/' + token + '.md', content: 'safe content' }]
  });
  assert.equal(provenance.contentHashes[0].file.includes(token), false);
  assert.match(provenance.contentHashes[0].file, /\[REDACTED\]/u);
});


test('discloses provenance hash truncation instead of silently omitting files', async () => {
  const files = Array.from({ length: 2001 }, (_, index) => ({
    filePath: 'skills/file-' + index + '.md',
    content: 'small inspected text'
  }));
  const provenance = await buildProvenance({ roots: [], files });
  assert.equal(provenance.contentHashes.length, 2000);
  assert.equal(provenance.contentHashesTruncated, true);
  assert.equal(provenance.contentHashesOmitted, 1);

  const report = createReport({ findings: [], filesScanned: files.length });
  report.provenance = provenance;
  assert.match(formatText(report), /Provenance hashes omitted: 1/i);
  assert.match(toMarkdown(report), /Provenance hashes omitted: 1/i);
  const sarif = toSarif(report);
  assert.equal(sarif.runs[0].properties.provenanceContentHashesTruncated, true);
  assert.equal(sarif.runs[0].properties.provenanceContentHashesOmitted, 1);
});


test('discloses provenance hash truncation instead of silently omitting files', async () => {
  const files = Array.from({ length: 2001 }, (_, index) => ({
    filePath: 'skills/file-' + index + '.md',
    content: 'small inspected text'
  }));
  const provenance = await buildProvenance({ roots: [], files });
  assert.equal(provenance.contentHashes.length, 2000);
  assert.equal(provenance.contentHashesTruncated, true);
  assert.equal(provenance.contentHashesOmitted, 1);

  const report = createReport({ findings: [], filesScanned: files.length });
  report.provenance = provenance;
  assert.match(formatText(report), /Provenance hashes omitted: 1/i);
  assert.match(toMarkdown(report), /Provenance hashes omitted: 1/i);
  const sarif = toSarif(report);
  assert.equal(sarif.runs[0].properties.provenanceContentHashesTruncated, true);
  assert.equal(sarif.runs[0].properties.provenanceContentHashesOmitted, 1);
});
