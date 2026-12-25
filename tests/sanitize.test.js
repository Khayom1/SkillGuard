import assert from 'node:assert/strict';
import test from 'node:test';
import { SECRET_PATTERNS, sanitizeAndRedactText, sanitizeAndRedactSnippet } from '../src/sanitize.js';

// Use the same pattern iteration as SG005; all inputs are synthetic strings.
function labels(text) {
  return SECRET_PATTERNS.flatMap(({ regex, label }) =>
    Array.from(text.matchAll(new RegExp(regex.source, regex.flags)), () => label));
}

test('a recognized provider-shaped token has one specific rather than duplicate generic finding', () => {
  const synthetic = 'sk-ant-api03-' + 'B'.repeat(30);
  assert.deepEqual(labels(synthetic), ['Anthropic API key']);
  assert.equal(sanitizeAndRedactText(synthetic), '[REDACTED]');
});

test('generic detection and redaction still work for other and incomplete provider shapes', () => {
  for (const synthetic of [
    'sk-' + 'C'.repeat(30),
    'sk-proj-' + 'D'.repeat(30),
    'sk-ant-api03-' + 'E'.repeat(19)
  ]) {
    assert.deepEqual(labels(synthetic), ['API-key-like token']);
    assert.equal(sanitizeAndRedactText(synthetic), '[REDACTED]');
  }
});

test('short benign examples remain unchanged', () => {
  const example = 'sk-demo sk-ant-api03-example';
  assert.deepEqual(labels(example), []);
  assert.equal(sanitizeAndRedactText(example), example);
});

test('repeated provider-shaped and independent generic tokens remain detectable and redacted', () => {
  const provider = 'sk-ant-api03-' + 'F'.repeat(30);
  const generic = 'sk-' + 'G'.repeat(30);
  const text = provider + ' ' + generic + ' ' + provider;
  assert.deepEqual(labels(text).sort(), ['API-key-like token', 'Anthropic API key', 'Anthropic API key']);
  assert.equal(sanitizeAndRedactSnippet(text), '[REDACTED] [REDACTED] [REDACTED]');
});

test('redaction preserves full coverage when provider-shaped synthetic tokens contain overlapping key-like spans', () => {
  for (const prefixLength of [0, 5, 19, 20, 24, 40]) {
    const synthetic = 'sk-ant-api03-' + 'H'.repeat(prefixLength) + '-sk-' + 'J'.repeat(30);
    assert.ok(labels(synthetic).includes('Anthropic API key'));
    assert.ok(sanitizeAndRedactText(synthetic) === '[REDACTED]');
    assert.ok(sanitizeAndRedactSnippet('prefix ' + synthetic + ' suffix') === 'prefix [REDACTED] suffix');
  }
});
