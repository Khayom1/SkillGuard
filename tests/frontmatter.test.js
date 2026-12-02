import assert from 'node:assert/strict';
import test from 'node:test';
import { parseFrontmatter } from '../src/frontmatter.js';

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
