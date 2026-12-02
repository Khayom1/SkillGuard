import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { collectFiles, createCollectionBudget } from '../src/files.js';
import { compareCodeUnits } from '../src/order.js';
import { assertOutputDoesNotAliasInputs, readRegularFile, writeRegularFile } from '../src/safe-fs.js';

test('enforces maxFiles across multiple explicit file inputs', async (t) => {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), 'skillguard-files-'));
  t.after(() => fs.rm(root, { recursive: true, force: true }));
  const first = path.join(root, 'first.md');
  const second = path.join(root, 'second.md');
  await fs.writeFile(first, '# first');
  await fs.writeFile(second, '# second');

  const result = await collectFiles([first, second], { maxFiles: 1 });
  assert.equal(result.files.length, 1);
  assert.equal(result.files[0].filePath, first);
  assert.ok(result.skipped.some((item) => item.file === second && /File limit/.test(item.reason)));
});



test('reports skill directories omitted after the file limit is reached', async (t) => {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), 'skillguard-bundle-'));
  t.after(() => fs.rm(root, { recursive: true, force: true }));
  const first = path.join(root, 'alpha');
  const second = path.join(root, 'beta');
  await fs.mkdir(first);
  await fs.mkdir(second);
  await fs.writeFile(path.join(first, 'SKILL.md'), ['---', 'name: alpha', 'description: first skill', '---', ''].join('\n'));
  await fs.writeFile(path.join(second, 'SKILL.md'), ['---', 'name: beta', 'description: second skill', '---', ''].join('\n'));

  const result = await collectFiles([root], { maxFiles: 1 });
  assert.equal(result.files.length, 1);
  assert.equal(result.files[0].filePath, path.join(first, 'SKILL.md'));
  assert.ok(result.skipped.some((item) => item.file === second && item.reason.includes('File limit (1) reached')));
});

test('reports symbolic links discovered while locating nested skills', async (t) => {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), 'skillguard-symlink-'));
  t.after(() => fs.rm(root, { recursive: true, force: true }));
  const skills = path.join(root, 'skills');
  const outside = path.join(root, 'outside');
  await fs.mkdir(skills);
  await fs.mkdir(outside);
  await fs.writeFile(path.join(outside, 'SKILL.md'), '---\nname: outside\ndescription: Outside skill.\n---\n');
  await fs.symlink(outside, path.join(skills, 'linked-skill'), 'dir');

  const result = await collectFiles([skills]);
  assert.equal(result.files.length, 0);
  assert.ok(result.skipped.some((item) => item.file === path.join(skills, 'linked-skill') && /symbolic link/i.test(item.reason)));
});

test('limits directory traversal during skill discovery', async (t) => {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), 'skillguard-dir-limit-'));
  t.after(() => fs.rm(root, { recursive: true, force: true }));
  for (const name of ['a', 'b', 'c']) {
    await fs.mkdir(path.join(root, name));
    await fs.writeFile(path.join(root, name, 'note.txt'), name);
  }
  const result = await collectFiles([root], { maxDirectories: 2 });
  assert.ok(result.skipped.some((item) => /Directory limit \(2\) reached/.test(item.reason)));
});

test('rejects invalid traversal limits', async () => {
  await assert.rejects(() => collectFiles(['.'], { maxDirectories: 0 }), /limits must be positive/i);
  await assert.rejects(() => collectFiles(['.'], { maxEntries: 0 }), /maxEntries/i);
  await assert.rejects(() => collectFiles(['.'], { maxEntries: 1000001 }), /maxEntries/i);
});

test('bounds directory enumeration and discards a partial listing when the entry budget is exceeded', async (t) => {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), 'skillguard-entry-limit-'));
  t.after(() => fs.rm(root, { recursive: true, force: true }));
  await fs.writeFile(path.join(root, 'SKILL.md'), '---\nname: bounded\ndescription: Bounded skill.\n---\n');
  for (const name of ['a.md', 'b.md', 'c.md', 'd.md']) {
    await fs.writeFile(path.join(root, name), '# content');
  }

  const result = await collectFiles([root], { maxEntries: 3 });
  assert.equal(result.files.length, 0);
  assert.equal(result.skipped.length, 1);
  assert.match(result.skipped[0].reason, /Directory entry limit.*3/);
});

test('bounds directory entries while discovering nested skills', async (t) => {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), 'skillguard-discovery-entry-limit-'));
  t.after(() => fs.rm(root, { recursive: true, force: true }));
  for (const name of ['alpha', 'beta', 'gamma', 'delta']) {
    await fs.mkdir(path.join(root, name));
  }

  const result = await collectFiles([root], { maxEntries: 3 });
  assert.equal(result.files.length, 0);
  assert.equal(result.skipped.length, 1);
  assert.match(result.skipped[0].reason, /Directory entry limit.*3/);
});

test('handles empty files and Unicode filenames without crashing', async (t) => {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), 'skillguard-unicode-'));
  t.after(() => fs.rm(root, { recursive: true, force: true }));
  const empty = path.join(root, 'empty.md');
  const unicode = path.join(root, 'тест-技能-🛡️.md');
  await fs.writeFile(empty, '');
  await fs.writeFile(unicode, '# safe content');
  const result = await collectFiles([root]);
  assert.equal(result.files.length, 2);
  assert.equal(result.skipped.length, 0);
});

test('skips binary files containing null bytes', async (t) => {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), 'skillguard-binary-'));
  t.after(() => fs.rm(root, { recursive: true, force: true }));
  const file = path.join(root, 'payload.txt');
  await fs.writeFile(file, Buffer.from([0x41, 0x00, 0x42]));
  const result = await collectFiles([file]);
  assert.equal(result.files.length, 0);
  assert.ok(result.skipped.some((item) => /Binary or null-byte/.test(item.reason)));
});

test('skips oversized files and rejects invalid maxFileBytes values', async (t) => {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), 'skillguard-size-'));
  t.after(() => fs.rm(root, { recursive: true, force: true }));
  const file = path.join(root, 'large.md');
  await fs.writeFile(file, '1234567890');
  const result = await collectFiles([file], { maxFileBytes: 5 });
  assert.equal(result.files.length, 0);
  assert.ok(result.skipped.some((item) => /exceeds 5 bytes/.test(item.reason)));
  await assert.rejects(() => collectFiles([file], { maxFileBytes: 0 }), /limits must be positive/i);
  await assert.rejects(() => collectFiles([file], { maxFileBytes: Number.MAX_SAFE_INTEGER + 1 }), /limits must be positive/i);
});

test('enforces maximum traversal depth', async (t) => {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), 'skillguard-depth-'));
  t.after(() => fs.rm(root, { recursive: true, force: true }));
  const deep = path.join(root, 'one', 'two', 'three');
  await fs.mkdir(deep, { recursive: true });
  await fs.writeFile(path.join(deep, 'note.md'), 'deep');
  const result = await collectFiles([root], { maxDepth: 1 });
  assert.equal(result.files.length, 0);
  assert.ok(result.skipped.some((item) => /Directory depth limit/.test(item.reason)));
});

test('handles a large directory while respecting the file cap', async (t) => {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), 'skillguard-many-'));
  t.after(() => fs.rm(root, { recursive: true, force: true }));
  for (let index = 0; index < 300; index += 1) {
    await fs.writeFile(path.join(root, `file-${String(index).padStart(4, '0')}.md`), `# file ${index}`);
  }
  const result = await collectFiles([root], { maxFiles: 75 });
  assert.equal(result.files.length, 75);
  assert.ok(result.skipped.some((item) => /File limit \(75\) reached/.test(item.reason)));
});



test('safe file reads reject symlinks and non-regular files', async (t) => {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), 'skillguard-safe-read-'));
  t.after(() => fs.rm(root, { recursive: true, force: true }));
  const target = path.join(root, 'target.md');
  const link = path.join(root, 'link.md');
  await fs.writeFile(target, 'safe content');
  await fs.symlink(target, link);
  await assert.rejects(() => readRegularFile(link), /symbolic link/i);
  await assert.rejects(() => readRegularFile(root), /non-regular file/i);
});

test('safe file reads enforce byte limits before allocating file contents', async (t) => {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), 'skillguard-safe-size-'));
  t.after(() => fs.rm(root, { recursive: true, force: true }));
  const file = path.join(root, 'large.md');
  await fs.writeFile(file, '1234567890');
  const result = await readRegularFile(file, { maxBytes: 5 });
  assert.equal(result.oversized, true);
  assert.equal(result.bytes, null);
  assert.equal(result.stat.size, 10);
});

test('reports unsupported binary assets instead of silently claiming full text coverage', async (t) => {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), 'skillguard-unsupported-'));
  t.after(() => fs.rm(root, { recursive: true, force: true }));
  await fs.writeFile(path.join(root, 'SKILL.md'), '---\nname: asset-skill\ndescription: A skill with an asset.\n---\n');
  await fs.writeFile(path.join(root, 'diagram.png'), Buffer.from([0x89, 0x50, 0x4e, 0x47]));
  const result = await collectFiles([root]);
  assert.equal(result.files.length, 1);
  assert.ok(result.skipped.some((item) => item.file.endsWith('diagram.png') && /unsupported file type/i.test(item.reason)));
});

test('safe file reads refuse canonical paths outside the selected root', async (t) => {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), 'skillguard-boundary-'));
  t.after(() => fs.rm(root, { recursive: true, force: true }));
  const outside = await fs.mkdtemp(path.join(os.tmpdir(), 'skillguard-outside-'));
  t.after(() => fs.rm(outside, { recursive: true, force: true }));
  const file = path.join(outside, 'secret.md');
  await fs.writeFile(file, 'outside content');
  await assert.rejects(() => readRegularFile(file, { allowedRoot: root }), /outside the scan root/i);
});

test('reports dependency and build directories excluded by the text scan policy', async (t) => {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), 'skillguard-excluded-dir-'));
  t.after(() => fs.rm(root, { recursive: true, force: true }));
  await fs.writeFile(path.join(root, 'SKILL.md'), '---\nname: sample-skill\ndescription: Example skill.\n---\n');
  await fs.mkdir(path.join(root, 'node_modules', 'example'), { recursive: true });
  await fs.writeFile(path.join(root, 'node_modules', 'example', 'index.js'), 'eval(input);');
  const result = await collectFiles([root]);
  assert.ok(result.skipped.some((item) => item.file.endsWith('node_modules') && /excluded by scan policy/i.test(item.reason)));
});

test('explicit unsupported file inputs are reported instead of scanned as text', async (t) => {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), 'skillguard-explicit-unsupported-'));
  t.after(() => fs.rm(root, { recursive: true, force: true }));
  const pdf = path.join(root, 'manual.pdf');
  await fs.writeFile(pdf, Buffer.from('%PDF-1.4 sample'));
  const result = await collectFiles([pdf]);
  assert.equal(result.files.length, 0);
  assert.ok(result.skipped.some((item) => item.file === pdf && /unsupported file type/i.test(item.reason)));
});

test('includes credential dotfiles and common extensionless build files', async (t) => {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), 'skillguard-dotfiles-'));
  t.after(() => fs.rm(root, { recursive: true, force: true }));
  const env = path.join(root, '.env');
  const dockerfile = path.join(root, 'Dockerfile');
  const privateKey = path.join(root, 'id_ed25519');
  await fs.writeFile(env, 'APP_MODE=production');
  await fs.writeFile(dockerfile, 'FROM node:20');
  await fs.writeFile(privateKey, '-----BEGIN OPENSSH PRIVATE KEY-----\\nnot-a-real-key\\n-----END OPENSSH PRIVATE KEY-----');
  const result = await collectFiles([env, dockerfile, privateKey]);
  assert.deepEqual(result.files.map((item) => item.filePath), [env, dockerfile, privateKey]);
  assert.equal(result.skipped.length, 0);
});



test('shares file, directory, and entry budgets across collection calls', async (t) => {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), 'skillguard-shared-budget-'));
  t.after(() => fs.rm(root, { recursive: true, force: true }));
  const first = path.join(root, 'first');
  const second = path.join(root, 'second');
  for (const directory of [first, second]) {
    await fs.mkdir(directory);
    await fs.writeFile(path.join(directory, 'SKILL.md'), '---\nname: shared-budget\ndescription: Shared budget test.\n---\n');
    await fs.writeFile(path.join(directory, 'reference.md'), '# reference');
  }

  const fileBudget = createCollectionBudget({ maxFiles: 1 });
  const firstFile = await collectFiles([path.join(first, 'SKILL.md')], { budget: fileBudget });
  const secondFile = await collectFiles([path.join(second, 'SKILL.md')], { budget: fileBudget });
  assert.equal(firstFile.files.length, 1);
  assert.equal(secondFile.files.length, 0);
  assert.ok(secondFile.skipped.some((item) => item.reason.includes('File limit (1) reached')));

  const directoryBudget = createCollectionBudget({ maxDirectories: 1 });
  const firstDirectory = await collectFiles([first], { budget: directoryBudget });
  const secondDirectory = await collectFiles([second], { budget: directoryBudget });
  assert.equal(firstDirectory.files.length, 2);
  assert.equal(secondDirectory.files.length, 0);
  assert.ok(secondDirectory.skipped.some((item) => item.reason.includes('Directory limit (1) reached')));

  const entryBudget = createCollectionBudget({ maxEntries: 2 });
  const firstEntries = await collectFiles([first], { budget: entryBudget });
  const secondEntries = await collectFiles([second], { budget: entryBudget });
  assert.equal(firstEntries.files.length, 2);
  assert.equal(secondEntries.files.length, 0);
  assert.ok(secondEntries.skipped.some((item) => item.reason.includes('Directory entry limit (2) reached')));
});


test('safe output writes create and atomically replace regular files', async (t) => {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), 'skillguard-safe-write-'));
  t.after(() => fs.rm(root, { recursive: true, force: true }));
  const output = path.join(root, 'report.json');

  const created = await writeRegularFile(output, '{"status":"first"}\\n');
  assert.equal(created.bytesWritten, Buffer.byteLength('{"status":"first"}\\n'));
  assert.equal(await fs.readFile(output, 'utf8'), '{"status":"first"}\\n');

  await writeRegularFile(output, '{"status":"second"}\\n');
  assert.equal(await fs.readFile(output, 'utf8'), '{"status":"second"}\\n');
});

test('safe output writes reject symlinks and non-regular destinations', async (t) => {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), 'skillguard-safe-write-links-'));
  t.after(() => fs.rm(root, { recursive: true, force: true }));
  const target = path.join(root, 'target.txt');
  const link = path.join(root, 'report.txt');
  await fs.writeFile(target, 'must remain unchanged');
  await fs.symlink(target, link);

  await assert.rejects(() => writeRegularFile(link, 'overwrite'), /symbolic link/i);
  assert.equal(await fs.readFile(target, 'utf8'), 'must remain unchanged');
  await assert.rejects(() => writeRegularFile(root, 'overwrite'), /non-regular file/i);
});

test('safe output replacement does not mutate other hard links to the old file', async (t) => {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), 'skillguard-safe-write-hardlink-'));
  t.after(() => fs.rm(root, { recursive: true, force: true }));
  const output = path.join(root, 'report.txt');
  const alias = path.join(root, 'alias.txt');
  await fs.writeFile(output, 'original');
  try {
    await fs.link(output, alias);
  } catch (error) {
    if (['EPERM', 'ENOTSUP', 'EOPNOTSUPP'].includes(error.code)) {
      t.skip('Hard links are unavailable on this filesystem.');
      return;
    }
    throw error;
  }

  await writeRegularFile(output, 'replacement');
  assert.equal(await fs.readFile(output, 'utf8'), 'replacement');
  assert.equal(await fs.readFile(alias, 'utf8'), 'original');
});


test('enforces a shared total byte budget across filesystem inputs', async (t) => {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), 'skillguard-total-bytes-'));
  t.after(() => fs.rm(root, { recursive: true, force: true }));
  const first = path.join(root, 'first.md');
  const second = path.join(root, 'second.md');
  await fs.writeFile(first, '1234');
  await fs.writeFile(second, '5678');

  const budget = createCollectionBudget({ maxTotalBytes: 6 });
  const firstResult = await collectFiles([first], { budget });
  const secondResult = await collectFiles([second], { budget });

  assert.equal(firstResult.files.length, 1);
  assert.equal(budget.bytesVisited, 4);
  assert.equal(secondResult.files.length, 0);
  assert.equal(budget.bytesExhausted, true);
  assert.ok(secondResult.skipped.some((item) => /Total scan byte limit/.test(item.reason)));
});

test('rejects invalid total scan byte budgets', () => {
  assert.throws(() => createCollectionBudget({ maxTotalBytes: 0 }), /maxTotalBytes/i);
  assert.throws(() => createCollectionBudget({ maxTotalBytes: Number.MAX_SAFE_INTEGER }), /maxTotalBytes/i);
});


test('safe output writes preserve writable modes and refuse read-only files', async (t) => {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), 'skillguard-safe-write-mode-'));
  t.after(() => fs.rm(root, { recursive: true, force: true }));
  const output = path.join(root, 'report.txt');
  await fs.writeFile(output, 'original');
  await fs.chmod(output, 0o664);

  await writeRegularFile(output, 'updated');
  if (process.platform !== 'win32') {
    assert.equal((await fs.stat(output)).mode & 0o777, 0o664);
  }

  await fs.chmod(output, 0o444);
  await assert.rejects(() => writeRegularFile(output, 'must not replace'), /read-only/i);
  assert.equal(await fs.readFile(output, 'utf8'), 'updated');
  await fs.chmod(output, 0o644);
});


test('orders discovered paths with locale-independent UTF-16 code-unit ordering', async (t) => {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), 'skillguard-order-'));
  t.after(() => fs.rm(root, { recursive: true, force: true }));
  const names = ['z.md', 'é.md', 'a.md', '🛡️.md'];
  for (const name of names) await fs.writeFile(path.join(root, name), 'safe content');
  const result = await collectFiles([root]);
  assert.deepEqual(result.files.map((item) => path.basename(item.filePath)), ['a.md', 'z.md', 'é.md', '🛡️.md']);
});

test('safe output guard rejects aliases through symlinked parent directories', async (t) => {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), 'skillguard-output-alias-'));
  t.after(() => fs.rm(root, { recursive: true, force: true }));
  const realDirectory = path.join(root, 'real');
  const aliasDirectory = path.join(root, 'alias');
  await fs.mkdir(realDirectory);
  const input = path.join(realDirectory, 'skill.md');
  await fs.writeFile(input, 'original input');
  try {
    await fs.symlink(realDirectory, aliasDirectory, 'dir');
  } catch (error) {
    if (['EPERM', 'ENOTSUP', 'EOPNOTSUPP'].includes(error.code)) {
      t.skip('Directory symlinks are unavailable on this platform.');
      return;
    }
    throw error;
  }

  await assert.rejects(
    () => assertOutputDoesNotAliasInputs(path.join(aliasDirectory, 'skill.md'), [input]),
    /Refusing to overwrite input path/i
  );
  await assert.doesNotReject(
    () => assertOutputDoesNotAliasInputs(path.join(aliasDirectory, 'report.json'), [input])
  );
  assert.equal(await fs.readFile(input, 'utf8'), 'original input');
});

test('safe output guard can reject new outputs inside a verified input directory', async (t) => {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), 'skillguard-output-root-'));
  t.after(() => fs.rm(root, { recursive: true, force: true }));
  await assert.rejects(
    () => assertOutputDoesNotAliasInputs(path.join(root, 'report.json'), [root], { rejectWithinDirectories: true }),
    /inside input directory/i
  );
});
