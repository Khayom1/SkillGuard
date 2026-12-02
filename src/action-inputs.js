import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const FAIL_ON_VALUES = new Set(['critical', 'high', 'medium', 'low', 'none']);
const CONTROL_CHARACTERS = /[\u0000-\u001f\u007f]/u;
const GLOB_METACHARACTERS = /[*?\[\]]/u;

function assertSafeRelativePath(value, label) {
  if (typeof value !== 'string' || value.length === 0 || value.trim() !== value) {
    throw new Error(label + ' must be a non-empty relative path.');
  }
  if (CONTROL_CHARACTERS.test(value)) {
    throw new Error(label + ' must not contain control characters.');
  }
  if (path.isAbsolute(value) || /^[A-Za-z]:/u.test(value) || value.startsWith('\\\\') || value.startsWith('//')) {
    throw new Error(label + ' must be relative to GITHUB_WORKSPACE.');
  }
  if (value.split(/[\\/]+/u).includes('..')) {
    throw new Error(label + ' must not contain parent-directory traversal.');
  }
  if (GLOB_METACHARACTERS.test(value)) {
    throw new Error(label + ' must not contain glob metacharacters.');
  }
}

function isWithin(root, candidate) {
  const relative = path.relative(root, candidate);
  return relative === '' || (
    relative !== '..' &&
    !relative.startsWith('..' + path.sep) &&
    !path.isAbsolute(relative)
  );
}

function canonicalizeExistingParent(parentPath) {
  let current = path.resolve(parentPath);
  const suffix = [];
  while (true) {
    let stat;
    try {
      stat = fs.lstatSync(current);
    } catch (error) {
      if (error.code !== 'ENOENT') throw error;
      const parent = path.dirname(current);
      if (parent === current) throw new Error('Unable to resolve SARIF output parent.');
      suffix.unshift(path.basename(current));
      current = parent;
      continue;
    }
    if (stat.isSymbolicLink()) {
      return path.resolve(fs.realpathSync(current), ...suffix);
    }
    if (!stat.isDirectory()) {
      throw new Error('sarif-file parent path must resolve to a directory.');
    }
    return path.resolve(fs.realpathSync(current), ...suffix);
  }
}

export function resolveActionInput(value, workspace, label = 'path') {
  const root = fs.realpathSync(workspace);
  assertSafeRelativePath(value, label);
  const candidate = path.resolve(root, value);
  if (!isWithin(root, candidate)) {
    throw new Error(label + ' resolves outside GITHUB_WORKSPACE.');
  }

  let stat;
  try {
    stat = fs.lstatSync(candidate);
  } catch {
    throw new Error(label + ' does not exist or cannot be inspected.');
  }
  if (stat.isSymbolicLink()) {
    throw new Error(label + ' must not be a symbolic link.');
  }
  if (!stat.isFile() && !stat.isDirectory()) {
    throw new Error(label + ' must resolve to a regular file or directory.');
  }
  const canonical = fs.realpathSync(candidate);
  if (!isWithin(root, canonical)) {
    throw new Error(label + ' resolves outside GITHUB_WORKSPACE through a symlink.');
  }
  return { path: candidate, canonical };
}

export function resolveActionOutput(value, workspace, label = 'sarif-file') {
  const root = fs.realpathSync(workspace);
  assertSafeRelativePath(value, label);
  if (path.extname(value).toLowerCase() !== '.sarif') {
    throw new Error(label + ' must use the .sarif extension.');
  }
  const candidate = path.resolve(root, value);
  if (candidate === root || !isWithin(root, candidate)) {
    throw new Error(label + ' must resolve to a file inside GITHUB_WORKSPACE.');
  }

  const canonicalParent = canonicalizeExistingParent(path.dirname(candidate));
  const canonical = path.resolve(canonicalParent, path.basename(candidate));
  if (!isWithin(root, canonical)) {
    throw new Error(label + ' parent resolves outside GITHUB_WORKSPACE through a symlink.');
  }

  try {
    const stat = fs.lstatSync(candidate);
    if (stat.isSymbolicLink()) {
      throw new Error(label + ' must not replace a symbolic link.');
    }
    throw new Error(label + ' already exists; refusing to overwrite a workspace file.');
  } catch (error) {
    if (error.code !== 'ENOENT') throw error;
  }
  return { path: candidate, canonical };
}

export function validateActionInputs(env = process.env) {
  const workspace = env.GITHUB_WORKSPACE;
  if (typeof workspace !== 'string' || workspace.length === 0) {
    throw new Error('GITHUB_WORKSPACE is required.');
  }
  const root = fs.realpathSync(workspace);
  const failOn = env.SKILLGUARD_FAIL_ON ?? 'high';
  if (!FAIL_ON_VALUES.has(failOn)) {
    throw new Error('fail-on must be one of: critical, high, medium, low, none.');
  }
  const upload = env.SKILLGUARD_UPLOAD_SARIF ?? 'false';
  if (upload !== 'true' && upload !== 'false') {
    throw new Error('upload-sarif must be exactly true or false.');
  }
  const input = resolveActionInput(env.SKILLGUARD_PATH || '.', root, 'path');
  const output = resolveActionOutput(env.SKILLGUARD_SARIF || 'skillguard.sarif', root, 'sarif-file');
  return { root, input, output, failOn, uploadSarif: upload === 'true' };
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try {
    validateActionInputs();
  } catch (error) {
    process.stderr.write('SkillGuard Action: ' + error.message + '\n');
    process.exitCode = 1;
  }
}
