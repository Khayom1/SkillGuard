import assert from 'node:assert/strict';
import test from 'node:test';
import { parseFrontmatter, MAX_FRONTMATTER_BYTES, MAX_FRONTMATTER_LINES } from '../src/frontmatter.js';
import { MAX_ANALYSIS_LINES_PER_FILE } from '../src/limits.js';
import { MAX_FILE_BYTES } from '../src/files.js';

test('strips trailing YAML comments after double-quoted scalars', () => {
  const result = parseFrontmatter(`---
name: "commented-skill" # field comment
description: "A description with # inside quotes" # trailing comment
---
`);
  assert.equal(result.valid, true);
  assert.equal(result.fields.name, 'commented-skill');
  assert.equal(result.fields.description, 'A description with # inside quotes');
});

test('strips comments from plain scalars only at YAML comment boundaries', () => {
  const result = parseFrontmatter(`---
name: plain-skill
description: A hash#tag remains text, but this comment is removed # comment
---
`);
  assert.equal(result.valid, true);
  assert.equal(result.fields.description, 'A hash#tag remains text, but this comment is removed');
});

test('preserves hashes and doubled apostrophes inside single-quoted scalars', () => {
  const result = parseFrontmatter(`---
name: quoted-skill
description: 'A quoted # hash and ''single quotes''' # trailing comment
---
`);
  assert.equal(result.valid, true);
  assert.equal(result.fields.description, "A quoted # hash and 'single quotes'");
});

test('treats a comment-only scalar as empty', () => {
  const result = parseFrontmatter(`---
name: comment-only
description: # no description value
---
`);
  assert.equal(result.valid, false);
  assert.equal(result.fields.description, '');
  assert.match(result.errors.join(' '), /description.*missing or empty/i);
});

test('does not strip a hash that is part of an unquoted scalar', () => {
  const result = parseFrontmatter(`---
name: hash-skill
description: literal#hash-without-comment-spacing
---
`);
  assert.equal(result.valid, true);
  assert.equal(result.fields.description, 'literal#hash-without-comment-spacing');
});


test('rejects oversized direct frontmatter input before splitting it into lines', () => {
  assert.equal(MAX_FRONTMATTER_BYTES, MAX_FILE_BYTES);
  const newline = String.fromCharCode(10);
  const oversized = ['---', 'name: oversized-skill', `description: ${'x'.repeat(MAX_FRONTMATTER_BYTES)}`, '---', ''].join(newline);
  const result = parseFrontmatter(oversized);
  assert.equal(result.found, true);
  assert.equal(result.valid, false);
  assert.equal(result.truncated, true);
  assert.deepEqual(result.fields, {});
  assert.equal(result.body, '');
  assert.match(result.errors.join(' '), /exceeds 1048576 UTF-8 byte limit/u);
});

test('rejects frontmatter input with excessive line counts before splitting', () => {
  assert.equal(MAX_FRONTMATTER_LINES, MAX_ANALYSIS_LINES_PER_FILE);
  const newline = String.fromCharCode(10);
  const manyLines = ['---', 'name: many-lines', 'description: valid'].join(newline) + newline.repeat(MAX_FRONTMATTER_LINES);
  const result = parseFrontmatter(manyLines);
  assert.equal(result.found, true);
  assert.equal(result.valid, false);
  assert.equal(result.truncated, true);
  assert.deepEqual(result.fields, {});
  assert.equal(result.body, '');
  assert.match(result.errors.join(' '), /exceeds 100000 line limit/u);
});
