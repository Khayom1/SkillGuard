import crypto from 'node:crypto';
import path from 'node:path';
import { compareCodeUnits } from './order.js';
import { collectBundlePaths } from './files.js';
import { assertOutputDoesNotAliasInputs, readRegularFile } from './safe-fs.js';
import { VERSION } from './version.js';

const LOCK_VERSION = 1;
const DEFAULT_MAX_TOTAL_BYTES = 256 * 1024 * 1024;

async function isExistingSkillGuardLock(filePath) {
  try {
    const read = await readRegularFile(filePath, { maxBytes: 16 * 1024 * 1024 });
    if (read.oversized) return false;
    const document = JSON.parse(read.bytes.toString('utf8'));
    return document?.schemaVersion === LOCK_VERSION &&
      document?.tool?.name === 'SkillGuard' &&
      Array.isArray(document.files);
  } catch {
    return false;
  }
}

export async function createIntegrityLock(rootPath, options = {}) {
  const { root, boundaryRoot, files, skipped } = await collectBundlePaths(rootPath, options);
  if (options.outputPath) {
    const outputPath = path.resolve(options.outputPath);
    const relativeOutput = path.relative(root, outputPath);
    const firstComponent = relativeOutput.split(path.sep)[0];
    if (firstComponent.toLowerCase() === '.git') {
      throw new Error('Refusing to write an integrity lock inside Git metadata.');
    }
    const matchingInput = files.find((filePath) => path.resolve(filePath) === outputPath);
    let mayReplaceExistingLock = false;
    if (matchingInput) {
      if (path.basename(outputPath).toLowerCase() === 'skill.md') {
        await assertOutputDoesNotAliasInputs(outputPath, [matchingInput]);
      }
      mayReplaceExistingLock = outputPath === path.resolve(path.join(root, '.skillguard.lock.json')) ||
        await isExistingSkillGuardLock(outputPath);
      if (!mayReplaceExistingLock) await assertOutputDoesNotAliasInputs(outputPath, [matchingInput]);
    }
    const protectedFiles = matchingInput && mayReplaceExistingLock
      ? files.filter((filePath) => path.resolve(filePath) !== outputPath)
      : files;
    await assertOutputDoesNotAliasInputs(outputPath, protectedFiles);
  }
  const excluded = new Set([
    ...(options.exclude ?? []),
    ...(options.outputPath ? [options.outputPath] : [])
  ].map((item) => path.resolve(item)));
  const entries = [];
  const maxTotalBytes = options.maxTotalBytes ?? DEFAULT_MAX_TOTAL_BYTES;
  const maxFileBytes = options.maxFileBytes ?? 100 * 1024 * 1024;
  if (!Number.isSafeInteger(maxTotalBytes) || maxTotalBytes < 1) throw new Error('maxTotalBytes must be a positive safe integer.');
  if (!Number.isSafeInteger(maxFileBytes) || maxFileBytes < 1) throw new Error('maxFileBytes must be a positive safe integer.');
  let totalBytes = 0;
  for (const filePath of files) {
    if (excluded.has(path.resolve(filePath))) continue;
    const remainingBytes = maxTotalBytes - totalBytes;
    const read = await readRegularFile(filePath, { maxBytes: Math.min(maxFileBytes, remainingBytes), allowedRoot: boundaryRoot });
    if (read.oversized) {
      if (read.stat.size > maxFileBytes) {
        skipped.push({ file: filePath, reason: `File exceeds ${maxFileBytes} bytes.` });
        continue;
      }
      throw new Error(`Integrity lock total size limit (${maxTotalBytes} bytes) would be exceeded.`);
    }
    const { bytes, stat } = read;
    totalBytes += bytes.byteLength;
    entries.push({
      path: path.relative(root, filePath).split(path.sep).join('/'),
      size: bytes.byteLength,
      mode: (stat.mode & 0o777).toString(8),
      sha256: crypto.createHash('sha256').update(bytes).digest('hex')
    });
  }
  if (skipped.length) throw new Error(`Cannot create a reliable lock: ${skipped.length} file-system item(s) were skipped (for example, symbolic links, oversized files, or unreadable paths).`);
  entries.sort((a, b) => compareCodeUnits(a.path, b.path));
  return {
    schemaVersion: LOCK_VERSION,
    tool: { name: 'SkillGuard', version: VERSION },
    files: entries,
    skipped
  };
}

export async function verifyIntegrityLock(rootPath, lock, options = {}) {
  if (!lock || lock.schemaVersion !== LOCK_VERSION || !Array.isArray(lock.files)) {
    throw new Error('Invalid SkillGuard lock file: expected schemaVersion 1 and a files array.');
  }
  const maxFiles = options.maxFiles ?? 10000;
  if (!Number.isInteger(maxFiles) || maxFiles < 1) throw new Error('maxFiles must be a positive integer.');
  if (lock.files.length > maxFiles) throw new Error(`Invalid SkillGuard lock file: file count exceeds limit (${maxFiles}).`);
  const seenPaths = new Set();
  for (const entry of lock.files) {
    if (!entry || typeof entry !== 'object' || Array.isArray(entry)) throw new Error('Invalid SkillGuard lock file: each file entry must be an object.');
    const file = entry.path;
    if (typeof file !== 'string' || !file || file.startsWith('/') || file.includes('\\') || file.split('/').some((part) => !part || part === '.' || part === '..')) {
      throw new Error('Invalid SkillGuard lock file: file paths must be normalized relative paths.');
    }
    if (seenPaths.has(file)) throw new Error(`Invalid SkillGuard lock file: duplicate path "${file}".`);
    seenPaths.add(file);
    if (!Number.isSafeInteger(entry.size) || entry.size < 0 || typeof entry.sha256 !== 'string' || !/^[a-f0-9]{64}$/i.test(entry.sha256) || typeof entry.mode !== 'string' || !/^[0-7]{3,4}$/.test(entry.mode)) {
      throw new Error(`Invalid SkillGuard lock file: invalid metadata for "${file}".`);
    }
  }
  const excluded = new Set((options.exclude ?? []).map((item) => path.resolve(item)));
  const current = await createIntegrityLock(rootPath, { ...options, exclude: [...excluded] });
  const expectedByPath = new Map(lock.files.map((entry) => [entry.path, entry]));
  const currentByPath = new Map(current.files.map((entry) => [entry.path, entry]));
  const changed = [];
  const added = [];
  const missing = [];

  for (const [file, entry] of currentByPath) {
    const expected = expectedByPath.get(file);
    if (!expected) added.push(file);
    else if (expected.sha256 !== entry.sha256 || expected.size !== entry.size || expected.mode !== entry.mode) changed.push({ path: file, expected: { sha256: expected.sha256, size: expected.size, mode: expected.mode }, actual: { sha256: entry.sha256, size: entry.size, mode: entry.mode } });
  }
  for (const file of expectedByPath.keys()) if (!currentByPath.has(file)) missing.push(file);

  return {
    valid: changed.length === 0 && added.length === 0 && missing.length === 0,
    summary: { expected: expectedByPath.size, current: currentByPath.size, changed: changed.length, added: added.length, missing: missing.length },
    changed,
    added: added.sort(compareCodeUnits),
    missing: missing.sort(compareCodeUnits),
    skipped: current.skipped
  };
}
