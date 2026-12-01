import path from 'node:path';
import zlib from 'node:zlib';
import { promisify } from 'node:util';
import { readRegularFile } from './safe-fs.js';

const inflateRaw = promisify(zlib.inflateRaw);

const DEFAULTS = Object.freeze({
  maxEntries: 2000,
  maxUncompressedTotal: 32 * 1024 * 1024,
  maxUncompressedFile: 2 * 1024 * 1024,
  maxCompressedFile: 4 * 1024 * 1024,
  maxArchiveBytes: 40 * 1024 * 1024
});

function readU16(buf, offset) {
  return buf.readUInt16LE(offset);
}

function readU32(buf, offset) {
  return buf.readUInt32LE(offset);
}

function isSafeZipPath(name) {
  if (!name || typeof name !== 'string') return false;
  const normalized = name.replace(/\\/g, '/');
  if (normalized.startsWith('/') || normalized.includes('\0')) return false;
  if (normalized.split('/').some((part) => part === '..')) return false;
  if (/^[A-Za-z]:/.test(normalized)) return false;
  return true;
}

function isValidEndOfCentralDirectory(buf, offset) {
  if (offset + 22 > buf.length) return false;
  const commentLength = readU16(buf, offset + 20);
  if (offset + 22 + commentLength !== buf.length) return false;

  const diskNumber = readU16(buf, offset + 4);
  const centralDirectoryDisk = readU16(buf, offset + 6);
  const entriesOnDisk = readU16(buf, offset + 8);
  const totalEntries = readU16(buf, offset + 10);
  const centralSize = readU32(buf, offset + 12);
  const centralOffset = readU32(buf, offset + 16);

  // Multi-disk and ZIP64 archives are outside this bounded reader's supported format.
  if (diskNumber !== 0 || centralDirectoryDisk !== 0 || entriesOnDisk !== totalEntries) return false;
  if (totalEntries === 0xffff || centralSize === 0xffffffff || centralOffset === 0xffffffff) return false;
  if (centralOffset + centralSize !== offset) return false;

  if (totalEntries === 0) {
    return offset === 0 && centralOffset === 0 && centralSize === 0;
  }
  if (centralSize < totalEntries * 46) return false;

  let cursor = centralOffset;
  for (let index = 0; index < totalEntries; index += 1) {
    if (cursor + 46 > offset || readU32(buf, cursor) !== 0x02014b50) return false;
    const recordEnd = cursor + 46 +
      readU16(buf, cursor + 28) +
      readU16(buf, cursor + 30) +
      readU16(buf, cursor + 32);
    if (recordEnd > offset) return false;
    cursor = recordEnd;
  }
  return cursor === offset;
}

function findEndOfCentralDirectory(buf) {
  // EOCD may be followed by a comment; validate the candidate rather than trusting
  // the last signature, which may occur inside attacker-controlled comment bytes.
  const min = Math.max(0, buf.length - (22 + 65535));
  let found = -1;
  for (let i = buf.length - 22; i >= min; i -= 1) {
    if (readU32(buf, i) !== 0x06054b50 || !isValidEndOfCentralDirectory(buf, i)) continue;
    if (found !== -1) return -1; // Multiple valid interpretations are ambiguous.
    found = i;
  }
  return found;
}

/**
 * Read a ZIP archive into memory and return text members only.
 * Never writes extracted files to disk. Rejects traversal, symlinks (via external attrs when present),
 * oversized entries, and zip bombs via aggregate uncompressed limits.
 */
export async function readZipTextMembers(archivePath, options = {}) {
  const limits = { ...DEFAULTS, ...options };
  const absolute = path.resolve(archivePath);
  const archive = await readRegularFile(absolute, { maxBytes: limits.maxArchiveBytes, allowedRoot: options.allowedRoot });
  if (archive.oversized) throw new Error(`ZIP exceeds max archive size (${limits.maxArchiveBytes} bytes).`);
  const buf = archive.bytes;
  if (buf.length < 22) throw new Error('ZIP archive is too small or corrupt.');

  const eocd = findEndOfCentralDirectory(buf);
  if (eocd < 0) throw new Error('ZIP end-of-central-directory is missing or ambiguous.');

  const totalEntries = readU16(buf, eocd + 10);
  const centralSize = readU32(buf, eocd + 12);
  const centralOffset = readU32(buf, eocd + 16);
  const centralEnd = centralOffset + centralSize;
  if (totalEntries > limits.maxEntries) throw new Error(`ZIP has too many entries (${totalEntries} > ${limits.maxEntries}).`);
  if (centralEnd !== eocd) throw new Error('ZIP central directory bounds are invalid.');

  const members = [];
  const skipped = [];
  let cursor = centralOffset;
  let uncompressedTotal = 0;

  for (let index = 0; index < totalEntries; index += 1) {
    if (cursor + 46 > centralEnd || readU32(buf, cursor) !== 0x02014b50) {
      throw new Error('ZIP central directory is corrupt.');
    }
    const compression = readU16(buf, cursor + 10);
    const compressedSize = readU32(buf, cursor + 20);
    const uncompressedSize = readU32(buf, cursor + 24);
    const nameLen = readU16(buf, cursor + 28);
    const extraLen = readU16(buf, cursor + 30);
    const commentLen = readU16(buf, cursor + 32);
    const externalAttrs = readU32(buf, cursor + 38);
    const localHeaderOffset = readU32(buf, cursor + 42);
    const recordEnd = cursor + 46 + nameLen + extraLen + commentLen;
    if (recordEnd > centralEnd) throw new Error('ZIP central directory record exceeds its declared bounds.');
    const name = buf.subarray(cursor + 46, cursor + 46 + nameLen).toString('utf8');
    cursor = recordEnd;

    if (name.endsWith('/')) continue; // directory entry
    if (!isSafeZipPath(name)) {
      skipped.push({ file: name, reason: 'Unsafe ZIP path rejected (traversal or absolute path).' });
      continue;
    }
    // Unix symlink: high byte of external attrs often 0o120000 when created on Unix
    const mode = (externalAttrs >>> 16) & 0xffff;
    if ((mode & 0xf000) === 0xa000) {
      skipped.push({ file: name, reason: 'ZIP symlink entry rejected.' });
      continue;
    }
    if (compressedSize > limits.maxCompressedFile || uncompressedSize > limits.maxUncompressedFile) {
      skipped.push({ file: name, reason: 'ZIP entry exceeds size limits.' });
      continue;
    }
    if (uncompressedTotal + uncompressedSize > limits.maxUncompressedTotal) {
      skipped.push({ file: name, reason: 'ZIP uncompressed total size limit reached.' });
      continue;
    }
    if (compression !== 0 && compression !== 8) {
      skipped.push({ file: name, reason: `Unsupported ZIP compression method ${compression}.` });
      continue;
    }
    if (localHeaderOffset + 30 > buf.length || readU32(buf, localHeaderOffset) !== 0x04034b50) {
      skipped.push({ file: name, reason: 'ZIP local header is corrupt.' });
      continue;
    }
    const localNameLen = readU16(buf, localHeaderOffset + 26);
    const localExtraLen = readU16(buf, localHeaderOffset + 28);
    const dataStart = localHeaderOffset + 30 + localNameLen + localExtraLen;
    const dataEnd = dataStart + compressedSize;
    if (dataEnd > buf.length) {
      skipped.push({ file: name, reason: 'ZIP entry data extends past archive end.' });
      continue;
    }
    const compressed = buf.subarray(dataStart, dataEnd);
    const remainingTotal = limits.maxUncompressedTotal - uncompressedTotal;
    if (remainingTotal <= 0) {
      skipped.push({ file: name, reason: 'ZIP uncompressed total size limit reached.' });
      continue;
    }
    const outputLimit = Math.min(limits.maxUncompressedFile, remainingTotal);
    let raw;
    try {
      raw = compression === 0
        ? Buffer.from(compressed)
        : await inflateRaw(compressed, { maxOutputLength: outputLimit });
    } catch (error) {
      if (error?.code === 'ERR_BUFFER_TOO_LARGE') {
        const reason = remainingTotal <= limits.maxUncompressedFile
          ? 'ZIP uncompressed total size limit reached.'
          : 'ZIP entry exceeds size limits.';
        skipped.push({ file: name, reason });
      } else {
        skipped.push({ file: name, reason: 'ZIP entry failed to decompress.' });
      }
      continue;
    }
    if (raw.length > limits.maxUncompressedFile) {
      skipped.push({ file: name, reason: 'Decompressed ZIP entry exceeds size limit.' });
      continue;
    }
    if (raw.length > remainingTotal) {
      skipped.push({ file: name, reason: 'ZIP uncompressed total size limit reached.' });
      continue;
    }
    uncompressedTotal += raw.length;
    if (raw.includes(0)) {
      skipped.push({ file: name, reason: 'Binary ZIP member skipped.' });
      continue;
    }
    members.push({ filePath: name.replace(/\\/g, '/'), content: raw.toString('utf8') });
  }

  if (cursor !== centralEnd) throw new Error('ZIP central directory size does not match its entries.');
  return { members, skipped, archivePath: absolute };
}
