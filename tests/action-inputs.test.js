import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import {
  resolveActionInput,
  resolveActionOutput,
  validateActionInputs
} from '../src/action-inputs.js';

async function makeWorkspace(t) {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), 'skillguard-action-inputs-'));
  t.after(() => fs.rm(root, { recursive: true, force: true }));
  return root;
}

test('validates workspace-relative scan and SARIF paths', async (t) => {
  const root = await makeWorkspace(t);
  const skill = path.join(root, 'skills', 'demo');
  await fs.mkdir(skill, { recursive: true });
  await fs.writeFile(path.join(skill, 'SKILL.md'), '---\nname: demo\ndescription: Demo skill\n---\n');

  const result = validateActionInputs({
    GITHUB_WORKSPACE: root,
    SKILLGUARD_PATH: 'skills/demo',
    SKILLGUARD_FAIL_ON: 'high',
    SKILLGUARD_UPLOAD_SARIF: 'true',
    SKILLGUARD_SARIF: 'reports/scan.sarif'
  });
  assert.equal(result.input.path, path.join(result.root, 'skills', 'demo'));
  assert.equal(result.input.canonical, path.join(result.root, 'skills', 'demo'));
  assert.equal(result.output.path, path.join(result.root, 'reports', 'scan.sarif'));
  assert.equal(result.uploadSarif, true);
  assert.equal(result.failOn, 'high');
});

test('rejects traversal, absolute paths, and glob-based SARIF destinations', async (t) => {
  const root = await makeWorkspace(t);
  const skill = path.join(root, 'skill');
  await fs.mkdir(skill);
  assert.throws(() => resolveActionInput('../outside', root), /traversal|outside/i);
  assert.throws(() => resolveActionInput(path.resolve(root, '..'), root), /relative/i);
  assert.throws(() => resolveActionOutput('../outside.sarif', root), /traversal|outside/i);
  assert.throws(() => resolveActionOutput('reports/*.sarif', root), /glob/i);
  assert.throws(() => resolveActionOutput('reports/scan.txt', root), /\.sarif/i);
  assert.throws(() => resolveActionOutput('.', root), /\.sarif/i);
});

test('rejects existing SARIF targets instead of overwriting workspace files', async (t) => {
  const root = await makeWorkspace(t);
  const existing = path.join(root, 'existing.sarif');
  await fs.writeFile(existing, 'do not overwrite');
  assert.throws(() => resolveActionOutput('existing.sarif', root), /already exists/i);
});

test('rejects invalid fail-on and upload-sarif values', async (t) => {
  const root = await makeWorkspace(t);
  const skill = path.join(root, 'skill');
  await fs.mkdir(skill);
  assert.throws(() => validateActionInputs({
    GITHUB_WORKSPACE: root,
    SKILLGUARD_PATH: 'skill',
    SKILLGUARD_FAIL_ON: 'urgent',
    SKILLGUARD_UPLOAD_SARIF: 'false',
    SKILLGUARD_SARIF: 'scan.sarif'
  }), /fail-on/i);
  assert.throws(() => validateActionInputs({
    GITHUB_WORKSPACE: root,
    SKILLGUARD_PATH: 'skill',
    SKILLGUARD_FAIL_ON: 'high',
    SKILLGUARD_UPLOAD_SARIF: 'yes',
    SKILLGUARD_SARIF: 'scan.sarif'
  }), /upload-sarif/i);
});

test('rejects final-component input symlinks and output-parent symlink escapes', async (t) => {
  const root = await makeWorkspace(t);
  const outside = await fs.mkdtemp(path.join(os.tmpdir(), 'skillguard-action-outside-'));
  t.after(() => fs.rm(outside, { recursive: true, force: true }));
  const outsideFile = path.join(outside, 'secret.txt');
  await fs.writeFile(outsideFile, 'not for this action');
  const inputLink = path.join(root, 'input-link');
  const outputLink = path.join(root, 'output-link');
  try {
    await fs.symlink(outsideFile, inputLink, 'file');
    await fs.symlink(outside, outputLink, 'dir');
  } catch (error) {
    if (['EPERM', 'EACCES', 'ENOTSUP'].includes(error.code)) {
      t.skip('Symlink creation is unavailable on this runner.');
      return;
    }
    throw error;
  }
  assert.throws(() => resolveActionInput('input-link', root), /symbolic link/i);
  assert.throws(() => resolveActionOutput('output-link/scan.sarif', root), /outside GITHUB_WORKSPACE/i);
});
