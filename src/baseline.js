import fs from 'node:fs/promises';
import path from 'node:path';
import crypto from 'node:crypto';
import { readRegularFile, writeRegularFile } from './safe-fs.js';
import { MAX_FINDINGS_LIMIT } from './scanner.js';

export const MAX_BASELINE_BYTES = 8 * 1024 * 1024;
export const MAX_BASELINE_ENTRIES = MAX_FINDINGS_LIMIT;
export const MAX_BASELINE_FIELD_BYTES = 4 * 1024;

const DOCUMENT_KEYS = new Set(['schemaVersion', 'tool', 'version', 'createdAt', 'accepted']);
const ENTRY_KEYS = new Set(['id', 'ruleId', 'file', 'line', 'message', 'severity', 'acceptedAt', 'reason', 'author']);

function findingKey(finding) {
  return JSON.stringify([finding.ruleId, finding.file, String(finding.line), finding.message]);
}

function hashKey(key) {
  return crypto.createHash('sha256').update(key).digest('hex').slice(0, 16);
}

function assertPlainObject(value, label) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    throw new TypeError(label + ' must be an object.');
  }
  const prototype = Object.getPrototypeOf(value);
  if (prototype !== Object.prototype && prototype !== null) {
    throw new TypeError(label + ' must be a plain object.');
  }
  if (Object.getOwnPropertySymbols(value).length) {
    throw new TypeError(label + ' must not contain symbol properties.');
  }
  for (const key of Object.getOwnPropertyNames(value)) {
    const descriptor = Object.getOwnPropertyDescriptor(value, key);
    if (!descriptor || !Object.hasOwn(descriptor, 'value') || !descriptor.enumerable) {
      throw new TypeError(label + ' fields must be enumerable data properties.');
    }
  }
}


function assertRequiredKeys(value, required, label) {
  const missing = required.find((key) => !Object.hasOwn(value, key));
  if (missing) throw new TypeError(label + ' is missing required field: ' + missing);
}

function optionalOwn(value, key) {
  return Object.hasOwn(value, key) ? value[key] : undefined;
}

function assertAllowedKeys(value, allowed, label) {
  const unknown = Object.getOwnPropertyNames(value).find((key) => !allowed.has(key));
  if (unknown) throw new TypeError(label + ' contains unsupported field: ' + unknown);
}

function assertStringField(value, field, maxBytes, { optional = false, allowEmpty = true } = {}) {
  if (value === undefined && optional) return;
  if (typeof value !== 'string') throw new TypeError('Baseline ' + field + ' must be a string.');
  if (!allowEmpty && value.length === 0) throw new TypeError('Baseline ' + field + ' must not be empty.');
  if (Buffer.byteLength(value, 'utf8') > maxBytes) {
    throw new RangeError('Baseline ' + field + ' exceeds its ' + maxBytes + '-byte limit.');
  }
}

function validateLine(value) {
  if (typeof value === 'number') {
    if (!Number.isSafeInteger(value) || value < 0) {
      throw new TypeError('Baseline line must be a non-negative safe integer or a short string.');
    }
    return;
  }
  if (typeof value === 'string') {
    assertStringField(value, 'line', 32, { allowEmpty: false });
    return;
  }
  throw new TypeError('Baseline line must be a non-negative safe integer or a short string.');
}

function validateEntry(entry) {
  assertPlainObject(entry, 'Baseline entry');
  assertRequiredKeys(entry, ['ruleId', 'file', 'line', 'message', 'severity'], 'Baseline entry');
  assertAllowedKeys(entry, ENTRY_KEYS, 'Baseline entry');
  assertStringField(entry.ruleId, 'ruleId', 128, { allowEmpty: false });
  assertStringField(entry.file, 'file', 2048, { allowEmpty: false });
  validateLine(entry.line);
  assertStringField(entry.message, 'message', MAX_BASELINE_FIELD_BYTES, { allowEmpty: false });
  assertStringField(entry.severity, 'severity', 32, { allowEmpty: false });
  assertStringField(optionalOwn(entry, 'id'), 'id', 64, { optional: true, allowEmpty: false });
  assertStringField(optionalOwn(entry, 'acceptedAt'), 'acceptedAt', 64, { optional: true, allowEmpty: false });
  assertStringField(optionalOwn(entry, 'reason'), 'reason', 1024, { optional: true });
  assertStringField(optionalOwn(entry, 'author'), 'author', 256, { optional: true });
}

function estimateBaselineBytes(document) {
  const header = { schemaVersion: document.schemaVersion, accepted: [] };
  if (Object.hasOwn(document, 'tool')) header.tool = optionalOwn(document, 'tool');
  if (Object.hasOwn(document, 'version')) header.version = optionalOwn(document, 'version');
  if (Object.hasOwn(document, 'createdAt')) header.createdAt = optionalOwn(document, 'createdAt');
  let total = Buffer.byteLength(JSON.stringify(header), 'utf8');

  for (let index = 0; index < document.accepted.length; index += 1) {
    const entry = document.accepted[index];
    validateEntry(entry);
    const serialized = JSON.stringify(entry);
    if (typeof serialized !== 'string') throw new TypeError('Baseline entry is not JSON-serializable.');
    total += Buffer.byteLength(serialized, 'utf8') + (index > 0 ? 1 : 0);
    if (total > MAX_BASELINE_BYTES) {
      throw new RangeError('Baseline file exceeds the ' + MAX_BASELINE_BYTES + '-byte size limit.');
    }
  }
  return total;
}

function validateBaselineDocument(document) {
  assertPlainObject(document, 'Baseline document');
  assertRequiredKeys(document, ['schemaVersion', 'accepted'], 'Baseline document');
  assertAllowedKeys(document, DOCUMENT_KEYS, 'Baseline document');
  if (!document || document.schemaVersion !== 1 || !Array.isArray(document.accepted)) {
    throw new Error('Baseline file is missing schemaVersion=1 or accepted[].');
  }
  if (document.accepted.length > MAX_BASELINE_ENTRIES) {
    throw new RangeError('Baseline contains more than ' + MAX_BASELINE_ENTRIES + ' accepted entries.');
  }
  assertStringField(optionalOwn(document, 'tool'), 'tool', 64, { optional: true, allowEmpty: false });
  if (Object.hasOwn(document, 'tool') && document.tool !== undefined && document.tool !== 'SkillGuard') {
    throw new TypeError('Baseline tool must be SkillGuard.');
  }
  assertStringField(optionalOwn(document, 'version'), 'version', 128, { optional: true, allowEmpty: false });
  assertStringField(optionalOwn(document, 'createdAt'), 'createdAt', 64, { optional: true, allowEmpty: false });
  estimateBaselineBytes(document);
  return document;
}

export function createBaselineDocument(options = {}) {
  assertPlainObject(options, 'Baseline options');
  assertAllowedKeys(options, new Set(['findings', 'reason', 'author', 'version']), 'Baseline options');
  const findings = (Object.hasOwn(options, 'findings') ? options.findings : undefined) ?? [];
  const reason = (Object.hasOwn(options, 'reason') ? options.reason : undefined) ?? '';
  const author = (Object.hasOwn(options, 'author') ? options.author : undefined) ?? '';
  const version = (Object.hasOwn(options, 'version') ? options.version : undefined) ?? '1';
  if (!Array.isArray(findings)) throw new TypeError('Baseline findings must be an array.');
  if (findings.length > MAX_BASELINE_ENTRIES) {
    throw new RangeError('Baseline cannot contain more than ' + MAX_BASELINE_ENTRIES + ' findings.');
  }
  assertStringField(reason, 'reason', 1024);
  assertStringField(author, 'author', 256);
  assertStringField(version, 'version', 128, { allowEmpty: false });

  const createdAt = new Date().toISOString();
  const document = { schemaVersion: 1, tool: 'SkillGuard', version, createdAt, accepted: [] };
  let estimatedBytes = Buffer.byteLength(JSON.stringify({ ...document, accepted: [] }), 'utf8');

  for (const finding of findings) {
    assertPlainObject(finding, 'Finding');
    assertRequiredKeys(finding, ['ruleId', 'file', 'line', 'message', 'severity'], 'Finding');
    assertStringField(finding.ruleId, 'ruleId', 128, { allowEmpty: false });
    assertStringField(finding.file, 'file', 2048, { allowEmpty: false });
    validateLine(finding.line);
    assertStringField(finding.message, 'message', MAX_BASELINE_FIELD_BYTES, { allowEmpty: false });
    assertStringField(finding.severity, 'severity', 32, { allowEmpty: false });

    const key = findingKey(finding);
    const entry = {
      id: hashKey(key),
      ruleId: finding.ruleId,
      file: finding.file,
      line: finding.line,
      message: finding.message,
      severity: finding.severity,
      acceptedAt: new Date().toISOString(),
      reason: reason || 'Accepted after manual review',
      author: author || ''
    };
    validateEntry(entry);
    estimatedBytes += Buffer.byteLength(JSON.stringify(entry), 'utf8') + (document.accepted.length > 0 ? 1 : 0);
    if (estimatedBytes > MAX_BASELINE_BYTES) {
      throw new RangeError('Baseline file exceeds the ' + MAX_BASELINE_BYTES + '-byte size limit.');
    }
    document.accepted.push(entry);
  }
  return document;
}

export async function loadBaseline(filePath) {
  const absolute = path.resolve(filePath);
  const result = await readRegularFile(absolute, { maxBytes: MAX_BASELINE_BYTES });
  if (result.oversized) throw new Error('Baseline file exceeds size limit.');
  const doc = JSON.parse(result.bytes.toString('utf8'));
  return validateBaselineDocument(doc);
}

export async function writeBaseline(filePath, document, options = {}) {
  validateBaselineDocument(document);
  const serialized = JSON.stringify(document, null, 2) + '\n';
  if (Buffer.byteLength(serialized, 'utf8') > MAX_BASELINE_BYTES) {
    throw new RangeError('Baseline file exceeds the ' + MAX_BASELINE_BYTES + '-byte size limit.');
  }
  const absolute = path.resolve(filePath);
  await fs.mkdir(path.dirname(absolute), { recursive: true });
  await writeRegularFile(absolute, serialized, {
    encoding: 'utf8',
    inputPaths: options.inputPaths
  });
  return absolute;
}

/**
 * Apply baseline: findings matching accepted entries are moved to suppressed[].
 * Matching is by ruleId + file + line + message (stable key).
 */
export function applyBaseline(findings, baselineDoc) {
  if (baselineDoc == null) return { active: findings, suppressed: [] };
  if (!Array.isArray(baselineDoc.accepted)) {
    throw new TypeError('Baseline accepted must be an array.');
  }
  if (baselineDoc.accepted.length === 0) return { active: findings, suppressed: [] };
  validateBaselineDocument(baselineDoc);
  const acceptedKeys = new Set(baselineDoc.accepted.map((item) => findingKey(item)));
  const active = [];
  const suppressed = [];
  for (const finding of findings) {
    const key = findingKey(finding);
    if (acceptedKeys.has(key)) suppressed.push({ ...finding, suppressedByBaseline: true });
    else active.push(finding);
  }
  return { active, suppressed };
}

export function baselineStats(baselineDoc) {
  return {
    accepted: baselineDoc?.accepted?.length ?? 0,
    createdAt: baselineDoc?.createdAt ?? null
  };
}
