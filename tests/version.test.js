import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { VERSION } from '../src/version.js';

test('runtime version matches package metadata', async () => {
  const packageJson = JSON.parse(await readFile(new URL('../package.json', import.meta.url), 'utf8'));
  assert.match(VERSION, /^\d+\.\d+\.\d+$/);
  assert.equal(VERSION, packageJson.version);
});

test('citation has one quoted version readable by the publish workflow', async () => {
  const citation = await readFile(new URL('../CITATION.cff', import.meta.url), 'utf8');
  // publish.yml reads a top-level, double-quoted version with sed.
  const versions = citation.split(/\r?\n/).filter(line => line.startsWith('version:'));
  assert.deepEqual(versions, [`version: "${VERSION}"`]);
});
