import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import zlib from 'node:zlib';
import { spawnSync } from 'node:child_process';
import { readZipTextMembers } from '../src/zip.js';

function crc32(bytes) {
  let crc = 0xffffffff;
  for (const byte of bytes) {
    crc ^= byte;
    for (let bit = 0; bit < 8; bit += 1) {
      crc = (crc >>> 1) ^ ((crc & 1) ? 0xedb88320 : 0);
    }
  }
  return (crc ^ 0xffffffff) >>> 0;
}

function makeExtraField(id, data) {
  const value = Buffer.from(data);
  const field = Buffer.alloc(4 + value.length);
  field.writeUInt16LE(id, 0);
  field.writeUInt16LE(value.length, 2);
  value.copy(field, 4);
  return field;
}

function makeZip(entries, comment = Buffer.alloc(0)) {
  const localRecords = [];
  const centralRecords = [];
  let localOffset = 0;

  for (const entry of entries) {
    const name = entry.nameBytes ? Buffer.from(entry.nameBytes) : Buffer.from(entry.name, 'utf8');
    const flags = entry.flags ?? 0;
    const localExtra = Buffer.from(entry.localExtra ?? []);
    const centralExtra = Buffer.from(entry.centralExtra ?? []);
    const raw = Buffer.from(entry.content);
    const compressed = zlib.deflateRawSync(raw);
    const crc = crc32(raw);
    const declaredSize = entry.declaredSize ?? raw.length;

    const local = Buffer.alloc(30 + name.length + localExtra.length);
    local.writeUInt32LE(0x04034b50, 0);
    local.writeUInt16LE(20, 4);
    local.writeUInt16LE(flags, 6);
    local.writeUInt16LE(8, 8);
    local.writeUInt32LE(crc, 14);
    local.writeUInt32LE(compressed.length, 18);
    local.writeUInt32LE(declaredSize, 22);
    local.writeUInt16LE(name.length, 26);
    local.writeUInt16LE(localExtra.length, 28);
    name.copy(local, 30);
    localExtra.copy(local, 30 + name.length);
    localRecords.push(local, compressed);

    const central = Buffer.alloc(46 + name.length + centralExtra.length);
    central.writeUInt32LE(0x02014b50, 0);
    central.writeUInt16LE(0x0314, 4);
    central.writeUInt16LE(20, 6);
    central.writeUInt16LE(flags, 8);
    central.writeUInt16LE(8, 10);
    central.writeUInt32LE(crc, 16);
    central.writeUInt32LE(compressed.length, 20);
    central.writeUInt32LE(declaredSize, 24);
    central.writeUInt16LE(name.length, 28);
    central.writeUInt16LE(centralExtra.length, 30);
    central.writeUInt32LE(localOffset, 42);
    name.copy(central, 46);
    centralExtra.copy(central, 46 + name.length);
    centralRecords.push(central);

    localOffset += local.length + compressed.length;
  }

  const centralDirectory = Buffer.concat(centralRecords);
  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0);
  end.writeUInt16LE(entries.length, 8);
  end.writeUInt16LE(entries.length, 10);
  end.writeUInt32LE(centralDirectory.length, 12);
  end.writeUInt32LE(localOffset, 16);
  end.writeUInt16LE(comment.length, 20);
  return Buffer.concat([...localRecords, centralDirectory, end, comment]);
}

async function writeArchive(t, entries, comment) {
  const directory = await fs.mkdtemp(path.join(os.tmpdir(), 'skillguard-zip-'));
  t.after(() => fs.rm(directory, { recursive: true, force: true }));
  const archivePath = path.join(directory, 'bundle.zip');
  await fs.writeFile(archivePath, makeZip(entries, comment));
  return archivePath;
}

test('bounds decompressed ZIP output when the declared member size is understated', async (t) => {
  const archivePath = await writeArchive(t, [
    { name: 'payload.txt', content: Buffer.alloc(1024, 0x41), declaredSize: 0 }
  ]);
  const result = await readZipTextMembers(archivePath, {
    maxUncompressedFile: 128,
    maxUncompressedTotal: 512
  });

  assert.equal(result.members.length, 0);
  assert.ok(result.skipped.some((item) =>
    item.file === 'payload.txt' && /entry exceeds size limits/i.test(item.reason)
  ));
});

test('charges output from rejected oversized members against the archive-wide budget', async (t) => {
  const archivePath = await writeArchive(t, [
    { name: 'oversized.txt', content: Buffer.alloc(11, 0x41), declaredSize: 0 },
    { name: 'after.txt', content: 'after' }
  ]);
  const result = await readZipTextMembers(archivePath, {
    maxUncompressedFile: 10,
    maxUncompressedTotal: 10
  });

  assert.equal(result.members.length, 0);
  assert.ok(result.skipped.some((item) =>
    item.file === 'oversized.txt' && /total size limit/i.test(item.reason)
  ));
  assert.ok(result.skipped.some((item) =>
    item.file === 'after.txt' && /total size limit/i.test(item.reason)
  ));
});

test('enforces aggregate decompressed output limits using actual member sizes', async (t) => {
  const archivePath = await writeArchive(t, [
    { name: 'first.txt', content: '123456' },
    { name: 'second.txt', content: 'abcdef', declaredSize: 0 }
  ]);
  const result = await readZipTextMembers(archivePath, {
    maxUncompressedFile: 10,
    maxUncompressedTotal: 10
  });

  assert.deepEqual(result.members.map((item) => item.filePath), ['first.txt']);
  assert.equal(result.members[0].content, '123456');
  assert.ok(result.skipped.some((item) =>
    item.file === 'second.txt' && /total size limit/i.test(item.reason)
  ));
});

test('rejects ZIP members whose CRC32 metadata does not match decompressed content', async (t) => {
  const archivePath = await writeArchive(t, [
    { name: 'checksum.txt', content: 'integrity matters' }
  ]);
  const archive = await fs.readFile(archivePath);
  const eocd = archive.length - 22;
  const centralOffset = archive.readUInt32LE(eocd + 16);
  const incorrectCrc = (archive.readUInt32LE(centralOffset + 16) ^ 0xffffffff) >>> 0;
  archive.writeUInt32LE(incorrectCrc, 14);
  archive.writeUInt32LE(incorrectCrc, centralOffset + 16);
  await fs.writeFile(archivePath, archive);

  const result = await readZipTextMembers(archivePath);
  assert.equal(result.members.length, 0);
  assert.ok(result.skipped.some((item) =>
    item.file === 'checksum.txt' && /CRC32 checksum/i.test(item.reason)
  ));
});

test('counts decompressed bytes from CRC-rejected members against the archive limit', async (t) => {
  const archivePath = await writeArchive(t, [
    { name: 'bad-checksum.txt', content: '123456' },
    { name: 'second.txt', content: 'abcdef' }
  ]);
  const archive = await fs.readFile(archivePath);
  const eocd = archive.length - 22;
  const centralOffset = archive.readUInt32LE(eocd + 16);
  const incorrectCrc = (archive.readUInt32LE(centralOffset + 16) ^ 0xffffffff) >>> 0;
  archive.writeUInt32LE(incorrectCrc, 14);
  archive.writeUInt32LE(incorrectCrc, centralOffset + 16);
  await fs.writeFile(archivePath, archive);

  const result = await readZipTextMembers(archivePath, {
    maxUncompressedFile: 10,
    maxUncompressedTotal: 10
  });
  assert.equal(result.members.length, 0);
  assert.ok(result.skipped.some((item) =>
    item.file === 'bad-checksum.txt' && /CRC32 checksum/i.test(item.reason)
  ));
  assert.ok(result.skipped.some((item) =>
    item.file === 'second.txt' && /total size limit/i.test(item.reason)
  ));
});

test('rejects ZIP members whose decompressed length differs from metadata', async (t) => {
  const archivePath = await writeArchive(t, [
    { name: 'size.txt', content: 'declared size must match' }
  ]);
  const archive = await fs.readFile(archivePath);
  const eocd = archive.length - 22;
  const centralOffset = archive.readUInt32LE(eocd + 16);
  const incorrectSize = archive.readUInt32LE(centralOffset + 24) + 1;
  archive.writeUInt32LE(incorrectSize, 22);
  archive.writeUInt32LE(incorrectSize, centralOffset + 24);
  await fs.writeFile(archivePath, archive);

  const result = await readZipTextMembers(archivePath);
  assert.equal(result.members.length, 0);
  assert.ok(result.skipped.some((item) =>
    item.file === 'size.txt' && /decompressed size/i.test(item.reason)
  ));
});

test('reads ZIP archives through bounded regular-file access', async (t) => {
  const archivePath = await writeArchive(t, [
    { name: 'safe.txt', content: 'safe content' }
  ]);
  const size = (await fs.stat(archivePath)).size;
  await assert.rejects(
    () => readZipTextMembers(archivePath, { maxArchiveBytes: size - 1 }),
    /max archive size/i
  );

  const linkPath = archivePath + '.link';
  await fs.symlink(archivePath, linkPath);
  await assert.rejects(() => readZipTextMembers(linkPath), /symbolic link/i);
});

test('does not mistake an EOCD signature inside a ZIP comment for the archive terminator', async (t) => {
  const comment = Buffer.alloc(22);
  comment.writeUInt32LE(0x06054b50, 0);
  const archivePath = await writeArchive(t, [
    { name: 'payload.txt', content: 'scan this payload' }
  ], comment);

  const result = await readZipTextMembers(archivePath);
  assert.deepEqual(result.members.map((item) => item.filePath), ['payload.txt']);
  assert.equal(result.members[0].content, 'scan this payload');
});

test('rejects central-directory size metadata that does not cover its records', async (t) => {
  const archivePath = await writeArchive(t, [
    { name: 'payload.txt', content: 'scan this payload' }
  ]);
  const archive = await fs.readFile(archivePath);
  const eocd = archive.length - 22;
  archive.writeUInt32LE(archive.readUInt32LE(eocd + 12) - 1, eocd + 12);
  await fs.writeFile(archivePath, archive);

  await assert.rejects(
    () => readZipTextMembers(archivePath),
    /end-of-central-directory|central directory/i
  );
});


test('rejects a local header filename that differs from the central directory', async (t) => {
  const archivePath = await writeArchive(t, [
    { name: 'safe-file.txt', content: 'payload' }
  ]);
  const archive = await fs.readFile(archivePath);
  archive.write('../escape.txt', 30, 'utf8');
  await fs.writeFile(archivePath, archive);

  await assert.rejects(
    () => readZipTextMembers(archivePath),
    /filename.*central directory/i
  );
});

test('rejects member data that extends into the central directory', async (t) => {
  const archivePath = await writeArchive(t, [
    { name: 'payload.txt', content: 'payload' }
  ]);
  const archive = await fs.readFile(archivePath);
  const eocd = archive.length - 22;
  const centralOffset = archive.readUInt32LE(eocd + 16);
  const dataStart = 30 + archive.readUInt16LE(26) + archive.readUInt16LE(28);
  const oversizedCompressedSize = centralOffset - dataStart + 1;
  archive.writeUInt32LE(oversizedCompressedSize, 18);
  archive.writeUInt32LE(oversizedCompressedSize, centralOffset + 20);
  await fs.writeFile(archivePath, archive);

  await assert.rejects(
    () => readZipTextMembers(archivePath),
    /member data overlaps the central directory/i
  );
});

test('rejects central entries that reuse an overlapping local file record', async (t) => {
  const archivePath = await writeArchive(t, [
    { name: 'duplicate.txt', content: 'first' },
    { name: 'duplicate.txt', content: 'other' }
  ]);
  const archive = await fs.readFile(archivePath);
  const eocd = archive.length - 22;
  const centralOffset = archive.readUInt32LE(eocd + 16);
  const firstNameLength = archive.readUInt16LE(centralOffset + 28);
  const firstExtraLength = archive.readUInt16LE(centralOffset + 30);
  const firstCommentLength = archive.readUInt16LE(centralOffset + 32);
  const secondCentralOffset = centralOffset + 46 + firstNameLength + firstExtraLength + firstCommentLength;
  const firstCrc = archive.readUInt32LE(centralOffset + 16);
  const firstCompressedSize = archive.readUInt32LE(centralOffset + 20);
  const firstUncompressedSize = archive.readUInt32LE(centralOffset + 24);
  archive.writeUInt32LE(firstCrc, secondCentralOffset + 16);
  archive.writeUInt32LE(firstCompressedSize, secondCentralOffset + 20);
  archive.writeUInt32LE(firstUncompressedSize, secondCentralOffset + 24);
  archive.writeUInt32LE(0, secondCentralOffset + 42);
  await fs.writeFile(archivePath, archive);

  await assert.rejects(
    () => readZipTextMembers(archivePath),
    /local file records overlap/i
  );
});

test('reports traversal directory entries instead of silently ignoring them', async (t) => {
  const archivePath = await writeArchive(t, [
    { name: '../escape/', content: '' }
  ]);
  const result = await readZipTextMembers(archivePath);

  assert.equal(result.members.length, 0);
  assert.ok(result.skipped.some((item) =>
    item.file === '../escape/' && /unsafe ZIP path/i.test(item.reason)
  ));
});



test('accepts valid UTF-8 flagged filenames and returns NFC-normalized paths', async (t) => {
  const archivePath = await writeArchive(t, [
    { name: 'cafe\u0301.txt', flags: 0x0800, content: 'unicode filename' }
  ]);
  const result = await readZipTextMembers(archivePath);
  assert.deepEqual(result.members.map((item) => item.filePath), ['café.txt']);
  assert.equal(result.members[0].content, 'unicode filename');
});

test('rejects malformed UTF-8 filenames when the ZIP UTF-8 flag is set', async (t) => {
  const archivePath = await writeArchive(t, [
    { nameBytes: Buffer.from([0xff, 0x2e, 0x74, 0x78, 0x74]), flags: 0x0800, content: 'payload' }
  ]);
  await assert.rejects(
    () => readZipTextMembers(archivePath),
    /filename is not valid UTF-8/i
  );
});

test('rejects non-ASCII legacy ZIP filenames instead of silently mis-decoding them', async (t) => {
  const archivePath = await writeArchive(t, [
    { nameBytes: Buffer.from([0x82, 0x2e, 0x74, 0x78, 0x74]), content: 'payload' }
  ]);
  await assert.rejects(
    () => readZipTextMembers(archivePath),
    /unsupported non-ASCII legacy encoding/i
  );
});

test('rejects duplicate ZIP paths after separator and dot-segment normalization', async (t) => {
  const archivePath = await writeArchive(t, [
    { name: 'folder\\file.txt', content: 'first' },
    { name: 'folder/./file.txt', content: 'second' }
  ]);
  await assert.rejects(
    () => readZipTextMembers(archivePath),
    /duplicate normalized member path/i
  );
});

test('rejects ZIP paths that collide after Unicode NFC normalization', async (t) => {
  const archivePath = await writeArchive(t, [
    { name: 'café.txt', flags: 0x0800, content: 'composed' },
    { name: 'cafe\u0301.txt', flags: 0x0800, content: 'decomposed' }
  ]);
  await assert.rejects(
    () => readZipTextMembers(archivePath),
    /duplicate normalized member path/i
  );
});

test('rejects file and descendant path collisions in ZIP archives', async (t) => {
  const archivePath = await writeArchive(t, [
    { name: 'node', content: 'file' },
    { name: 'node/child.txt', content: 'child' }
  ]);
  await assert.rejects(
    () => readZipTextMembers(archivePath),
    /conflicts with file/i
  );
});


test('rejects case-insensitive duplicate ZIP member paths', async (t) => {
  const archivePath = await writeArchive(t, [
    { name: 'Readme.md', content: 'first' },
    { name: 'README.MD', content: 'second' }
  ]);
  await assert.rejects(
    () => readZipTextMembers(archivePath),
    /duplicate normalized member path.*case-insensitive collision/i
  );
});

test('rejects file and descendant collisions when path casing differs', async (t) => {
  for (const entries of [
    [
      { name: 'Assets', content: 'file' },
      { name: 'assets/child.txt', content: 'child' }
    ],
    [
      { name: 'assets/child.txt', content: 'child' },
      { name: 'ASSETS', content: 'file' }
    ]
  ]) {
    const archivePath = await writeArchive(t, entries);
    await assert.rejects(
      () => readZipTextMembers(archivePath),
      /conflicts with (file|existing descendant)/i
    );
  }
});

test('allows differently-cased sibling names under the same directory', async (t) => {
  const archivePath = await writeArchive(t, [
    { name: 'Assets/one.txt', content: 'one' },
    { name: 'assets/two.txt', content: 'two' }
  ]);
  const result = await readZipTextMembers(archivePath);
  assert.deepEqual(result.members.map((item) => item.filePath), ['Assets/one.txt', 'assets/two.txt']);
});

test('rejects Unicode Path extra fields in local and central ZIP headers', async (t) => {
  const originalName = Buffer.from('safe.txt', 'ascii');
  const unicodeName = Buffer.from('../escape.txt', 'utf8');
  const data = Buffer.alloc(5 + unicodeName.length);
  data.writeUInt8(1, 0);
  data.writeUInt32LE(crc32(originalName), 1);
  unicodeName.copy(data, 5);
  const unicodePathExtra = makeExtraField(0x7075, data);

  for (const location of ['localExtra', 'centralExtra']) {
    const archivePath = await writeArchive(t, [
      { name: 'safe.txt', content: 'payload', [location]: unicodePathExtra }
    ]);
    await assert.rejects(
      () => readZipTextMembers(archivePath),
      /unsupported Unicode Path extra field/i
    );
  }
});

test('rejects malformed extra-field records in local and central ZIP headers', async (t) => {
  const malformed = Buffer.from([0x34, 0x12, 0x08, 0x00, 0x01]);
  for (const location of ['localExtra', 'centralExtra']) {
    const archivePath = await writeArchive(t, [
      { name: 'safe.txt', content: 'payload', [location]: malformed }
    ]);
    await assert.rejects(
      () => readZipTextMembers(archivePath),
      /extra fields are malformed/i
    );
  }
});

test('accepts valid ZIP data descriptors with and without the optional signature', async (t) => {
  for (const withSignature of [true, false]) {
    const archivePath = await writeArchive(t, [
      { name: withSignature ? 'signed.txt' : 'unsigned.txt', content: 'descriptor payload' }
    ]);
    const original = await fs.readFile(archivePath);
    const oldEocd = original.length - 22;
    const oldCentralOffset = original.readUInt32LE(oldEocd + 16);
    const compressedSize = original.readUInt32LE(oldCentralOffset + 20);
    const uncompressedSize = original.readUInt32LE(oldCentralOffset + 24);
    const crc = original.readUInt32LE(oldCentralOffset + 16);
    const descriptor = Buffer.alloc(withSignature ? 16 : 12);
    const descriptorOffset = withSignature ? 4 : 0;

    if (withSignature) descriptor.writeUInt32LE(0x08074b50, 0);
    descriptor.writeUInt32LE(crc, descriptorOffset);
    descriptor.writeUInt32LE(compressedSize, descriptorOffset + 4);
    descriptor.writeUInt32LE(uncompressedSize, descriptorOffset + 8);

    const archive = Buffer.concat([
      original.subarray(0, oldCentralOffset),
      descriptor,
      original.subarray(oldCentralOffset)
    ]);
    const newCentralOffset = oldCentralOffset + descriptor.length;
    archive.writeUInt16LE(0x0008, 6);
    archive.writeUInt32LE(0, 14);
    archive.writeUInt32LE(0, 18);
    archive.writeUInt32LE(0, 22);
    archive.writeUInt16LE(0x0008, newCentralOffset + 8);
    archive.writeUInt32LE(newCentralOffset, archive.length - 22 + 16);
    await fs.writeFile(archivePath, archive);

    const result = await readZipTextMembers(archivePath);
    assert.equal(result.members.length, 1);
    assert.equal(result.members[0].content, 'descriptor payload');
  }
});


test('skips ZIP paths whose trailing dots or spaces can normalize into traversal or collisions on Windows', async (t) => {
  for (const name of ['.. /escape.txt', 'folder./payload.txt', 'folder /payload.txt']) {
    const archivePath = await writeArchive(t, [{ name, content: 'payload' }]);
    const result = await readZipTextMembers(archivePath);
    assert.equal(result.members.length, 0, name);
    assert.ok(result.skipped.some((item) =>
      item.file === name && /unsafe ZIP path/i.test(item.reason)
    ), name);
  }
});

test('skips Windows reserved device names even when an extension is present', async (t) => {
  for (const { name, flags = 0 } of [
    { name: 'CON' },
    { name: 'CON.txt' },
    { name: 'folder/NUL.log' },
    { name: 'COM1' },
    { name: 'LPT¹.txt', flags: 0x0800 },
    { name: 'CONIN$' },
    { name: 'CONOUT$' }
  ]) {
    const archivePath = await writeArchive(t, [{ name, flags, content: 'payload' }]);
    const result = await readZipTextMembers(archivePath);
    assert.equal(result.members.length, 0, name);
    assert.ok(result.skipped.some((item) =>
      item.file === name && /unsafe ZIP path/i.test(item.reason)
    ), name);
  }
});

test('skips Windows-invalid filename characters and alternate data stream paths', async (t) => {
  for (const name of ['report.txt:secret', 'bad?.txt', 'bad<name>.txt', 'bad|name.txt', 'bad*.txt', 'bad".txt']) {
    const archivePath = await writeArchive(t, [{ name, content: 'payload' }]);
    const result = await readZipTextMembers(archivePath);
    assert.equal(result.members.length, 0, name);
    assert.ok(result.skipped.some((item) =>
      item.file === name && /unsafe ZIP path/i.test(item.reason)
    ), name);
  }
});


test('CLI shares the total scan byte budget across multiple ZIP archives', async (t) => {
  const first = await writeArchive(t, [
    { name: 'first.md', content: '1234' }
  ]);
  const second = await writeArchive(t, [
    { name: 'second.md', content: '5678' }
  ]);
  const cli = path.resolve('src/cli.js');
  const result = spawnSync(process.execPath, [
    cli, first, second,
    '--format', 'json',
    '--fail-on', 'none',
    '--max-total-bytes', '6'
  ], {
    cwd: process.cwd(),
    encoding: 'utf8',
    timeout: 10000
  });

  assert.ifError(result.error);
  assert.equal(result.status, 2, result.stderr);
  const report = JSON.parse(result.stdout);
  assert.equal(report.summary.filesScanned, 1);
  assert.equal(report.summary.complete, false);
  assert.ok(report.skipped.some((item) => /ZIP uncompressed total size limit reached|Total scan byte limit/.test(item.reason)));
});


test('rejects invalid and raised ZIP resource limits before reading an archive', async () => {
  const missingArchive = path.join(os.tmpdir(), 'skillguard-missing-limits-fixture.zip');
  const cases = [
    ['maxEntries', Number.NaN],
    ['maxEntries', Number.POSITIVE_INFINITY],
    ['maxEntries', 2001],
    ['maxUncompressedFile', Number.NaN],
    ['maxUncompressedFile', Number.POSITIVE_INFINITY],
    ['maxUncompressedFile', 2 * 1024 * 1024 + 1],
    ['maxCompressedFile', Number.NaN],
    ['maxCompressedFile', Number.POSITIVE_INFINITY],
    ['maxCompressedFile', 4 * 1024 * 1024 + 1],
    ['maxUncompressedTotal', Number.NaN],
    ['maxUncompressedTotal', Number.POSITIVE_INFINITY],
    ['maxUncompressedTotal', 32 * 1024 * 1024 + 1],
    ['maxArchiveBytes', Number.NaN],
    ['maxArchiveBytes', Number.POSITIVE_INFINITY],
    ['maxArchiveBytes', 40 * 1024 * 1024 + 1]
  ];

  for (const [name, value] of cases) {
    await assert.rejects(
      () => readZipTextMembers(missingArchive, { [name]: value }),
      new RegExp(name)
    );
  }
});

test('allows callers to lower ZIP budgets without raising built-in ceilings', async (t) => {
  const archivePath = await writeArchive(t, [
    { name: 'small.txt', content: 'ok' }
  ]);
  const result = await readZipTextMembers(archivePath, {
    maxEntries: 1,
    maxUncompressedFile: 8,
    maxUncompressedTotal: 8,
    maxCompressedFile: 32,
    maxArchiveBytes: 1024
  });
  assert.deepEqual(result.members.map((item) => item.filePath), ['small.txt']);
  assert.equal(result.members[0].content, 'ok');
});
