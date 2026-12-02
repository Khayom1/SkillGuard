import path from 'node:path';
import zlib from 'node:zlib';
import { TextDecoder } from 'node:util';
import { readRegularFile } from './safe-fs.js';

function inflateRawBounded(compressed, maxOutputLength) {
  return new Promise((resolve, reject) => {
    const inflater = zlib.createInflateRaw({ chunkSize: 64 });
    const chunks = [];
    let outputBytes = 0;
    let settled = false;

    const fail = (error) => {
      if (settled) return;
      settled = true;
      error.outputBytes = outputBytes;
      inflater.destroy();
      reject(error);
    };

    inflater.on('data', (chunk) => {
      if (settled) return;
      outputBytes += chunk.length;
      if (outputBytes > maxOutputLength) {
        const error = new Error('ZIP decompressed output exceeds its budget.');
        error.code = 'ERR_BUFFER_TOO_LARGE';
        fail(error);
        return;
      }
      chunks.push(chunk);
    });
    inflater.once('error', fail);
    inflater.once('end', () => {
      if (settled) return;
      settled = true;
      resolve(Buffer.concat(chunks, outputBytes));
    });
    inflater.end(compressed);
  });
}
const UTF8_DECODER = new TextDecoder('utf-8', { fatal: true });

export const MAX_ZIP_UNCOMPRESSED_TOTAL = 32 * 1024 * 1024;

const DEFAULTS = Object.freeze({
  maxEntries: 2000,
  maxUncompressedTotal: MAX_ZIP_UNCOMPRESSED_TOTAL,
  maxUncompressedFile: 2 * 1024 * 1024,
  maxCompressedFile: 4 * 1024 * 1024,
  maxArchiveBytes: 40 * 1024 * 1024
});

function normalizeLimits(options) {
  if (!options || typeof options !== 'object' || Array.isArray(options)) {
    throw new TypeError('ZIP options must be an object.');
  }
  const limits = {};
  for (const [name, ceiling] of Object.entries(DEFAULTS)) {
    const value = options[name] === undefined ? ceiling : options[name];
    if (!Number.isSafeInteger(value) || value < 0) {
      throw new RangeError(name + ' must be a non-negative safe integer.');
    }
    if (value > ceiling) {
      throw new RangeError(name + ' cannot exceed the built-in safety ceiling of ' + ceiling + '.');
    }
    limits[name] = value;
  }
  return limits;
}

function readU16(buf, offset) {
  return buf.readUInt16LE(offset);
}

function readU32(buf, offset) {
  return buf.readUInt32LE(offset);
}

const CRC32_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let index = 0; index < 256; index += 1) {
    let value = index;
    for (let bit = 0; bit < 8; bit += 1) {
      value = (value >>> 1) ^ ((value & 1) ? 0xedb88320 : 0);
    }
    table[index] = value >>> 0;
  }
  return table;
})();

function crc32(bytes) {
  let crc = 0xffffffff;
  for (const byte of bytes) {
    crc = CRC32_TABLE[(crc ^ byte) & 0xff] ^ (crc >>> 8);
  }
  return (crc ^ 0xffffffff) >>> 0;
}

const WINDOWS_INVALID_FILENAME_CHARS = /[\u0000-\u001f<>:"|?*]/u;
const WINDOWS_RESERVED_DEVICE_NAME = /^(?:CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|CLOCK\$|COM[1-9¹²³]|LPT[1-9¹²³])$/iu;

function isSafeZipPath(name) {
  if (!name || typeof name !== 'string') return false;
  const normalized = name.replace(/\\/g, '/');
  if (normalized.startsWith('/') || normalized.includes('\0')) return false;
  const segments = normalized.split('/');
  if (segments.some((segment) => {
    if (segment === '..') return true;
    if (!segment || segment === '.') return false;
    // Win32 removes trailing dots/spaces and treats device basenames as reserved,
    // even when an extension is present. Reject names whose extracted path could
    // therefore differ from the path SkillGuard analyzed.
    if (/[. ]$/u.test(segment) || WINDOWS_INVALID_FILENAME_CHARS.test(segment)) return true;
    const deviceName = segment.split('.', 1)[0].replace(/[ .]+$/u, '');
    return WINDOWS_RESERVED_DEVICE_NAME.test(deviceName);
  })) return false;
  if (/^[A-Za-z]:/.test(normalized)) return false;
  return true;
}

function decodeZipName(nameBytes, flags) {
  if ((flags & 0x0800) !== 0) {
    try {
      return UTF8_DECODER.decode(nameBytes);
    } catch {
      throw new Error('ZIP filename is not valid UTF-8.');
    }
  }
  if (nameBytes.some((byte) => byte > 0x7f)) {
    throw new Error('ZIP filename uses unsupported non-ASCII legacy encoding without the UTF-8 flag.');
  }
  return nameBytes.toString('ascii');
}

function validateExtraFields(extraBytes, location) {
  let cursor = 0;
  while (cursor < extraBytes.length) {
    if (cursor + 4 > extraBytes.length) {
      throw new Error(`ZIP ${location} extra fields are malformed.`);
    }
    const headerId = readU16(extraBytes, cursor);
    const dataLength = readU16(extraBytes, cursor + 2);
    const dataStart = cursor + 4;
    const dataEnd = dataStart + dataLength;
    if (dataEnd > extraBytes.length) {
      throw new Error(`ZIP ${location} extra fields are malformed.`);
    }
    if (headerId === 0x7075) {
      throw new Error(`ZIP ${location} uses an unsupported Unicode Path extra field.`);
    }
    cursor = dataEnd;
  }
}

function normalizeZipPath(name) {
  const normalized = name.normalize('NFC').replace(/\\/g, '/');
  if (!isSafeZipPath(normalized)) return null;
  const isDirectory = normalized.endsWith('/');
  const segments = normalized.split('/').filter((part) => part !== '' && part !== '.');
  if (segments.length === 0) return null;
  return { filePath: segments.join('/'), isDirectory };
}

function registerZipPath(zipPath, seenPaths) {
  const { filePath, isDirectory } = zipPath;
  // Lowercase after NFC normalization prevents distinct archive names from
  // collapsing onto one path when extracted on a case-insensitive filesystem.
  const collisionKey = filePath.toLowerCase().normalize('NFC');
  const existing = seenPaths.get(collisionKey);
  if (existing) {
    throw new Error(`ZIP contains duplicate normalized member path "${filePath}" (case-insensitive collision with "${existing.filePath}").`);
  }

  const segments = collisionKey.split('/');
  for (let index = 1; index < segments.length; index += 1) {
    const ancestor = segments.slice(0, index).join('/');
    const ancestorEntry = seenPaths.get(ancestor);
    if (ancestorEntry?.kind === 'file') {
      throw new Error(`ZIP member path conflicts with file "${ancestorEntry.filePath}".`);
    }
  }

  if (!isDirectory) {
    const descendantPrefix = `${collisionKey}/`;
    for (const [existingPath, existingEntry] of seenPaths) {
      if (existingPath.startsWith(descendantPrefix)) {
        throw new Error(`ZIP file path conflicts with existing descendant "${existingEntry.filePath}".`);
      }
    }
  }

  seenPaths.set(collisionKey, { filePath, kind: isDirectory ? 'directory' : 'file' });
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

function findDataDescriptorEnd(buf, offset, centralOffset, expected) {
  const candidates = [];
  if (
    offset + 12 <= centralOffset &&
    readU32(buf, offset) === expected.crc &&
    readU32(buf, offset + 4) === expected.compressedSize &&
    readU32(buf, offset + 8) === expected.uncompressedSize
  ) candidates.push(offset + 12);
  if (
    offset + 16 <= centralOffset &&
    readU32(buf, offset) === 0x08074b50 &&
    readU32(buf, offset + 4) === expected.crc &&
    readU32(buf, offset + 8) === expected.compressedSize &&
    readU32(buf, offset + 12) === expected.uncompressedSize
  ) candidates.push(offset + 16);
  if (candidates.length !== 1) {
    throw new Error('ZIP data descriptor is missing or inconsistent.');
  }
  return candidates[0];
}

function validateLocalRecord(buf, {
  localHeaderOffset,
  centralOffset,
  nameBytes,
  flags,
  compression,
  crc,
  compressedSize,
  uncompressedSize
}) {
  if (localHeaderOffset + 30 > centralOffset || readU32(buf, localHeaderOffset) !== 0x04034b50) {
    throw new Error('ZIP local header is missing or overlaps the central directory.');
  }

  const localFlags = readU16(buf, localHeaderOffset + 6);
  const localCompression = readU16(buf, localHeaderOffset + 8);
  const localCrc = readU32(buf, localHeaderOffset + 14);
  const localCompressedSize = readU32(buf, localHeaderOffset + 18);
  const localUncompressedSize = readU32(buf, localHeaderOffset + 22);
  const localNameLength = readU16(buf, localHeaderOffset + 26);
  const localExtraLength = readU16(buf, localHeaderOffset + 28);
  const localNameStart = localHeaderOffset + 30;
  const localNameEnd = localNameStart + localNameLength;

  if (localFlags !== flags) {
    throw new Error('ZIP local header flags do not match the central directory.');
  }
  if (localCompression !== compression) {
    throw new Error('ZIP local compression method does not match the central directory.');
  }
  if (
    localNameLength !== nameBytes.length ||
    localNameEnd > centralOffset ||
    !buf.subarray(localNameStart, localNameEnd).equals(nameBytes)
  ) {
    throw new Error('ZIP local filename does not match the central directory.');
  }

  const localExtraEnd = localNameEnd + localExtraLength;
  if (localExtraEnd > centralOffset) {
    throw new Error('ZIP local header fields overlap the central directory.');
  }
  validateExtraFields(buf.subarray(localNameEnd, localExtraEnd), 'local header');
  const dataStart = localExtraEnd;

  const hasDataDescriptor = (flags & 0x0008) !== 0;
  if (hasDataDescriptor) {
    if (
      (localCrc !== 0 && localCrc !== crc) ||
      (localCompressedSize !== 0 && localCompressedSize !== compressedSize) ||
      (localUncompressedSize !== 0 && localUncompressedSize !== uncompressedSize)
    ) {
      throw new Error('ZIP local sizes do not match the central directory.');
    }
  } else if (
    localCrc !== crc ||
    localCompressedSize !== compressedSize ||
    localUncompressedSize !== uncompressedSize
  ) {
    throw new Error('ZIP local sizes do not match the central directory.');
  }

  const dataEnd = dataStart + compressedSize;
  if (dataEnd > centralOffset) {
    throw new Error('ZIP member data overlaps the central directory.');
  }
  const recordEnd = hasDataDescriptor
    ? findDataDescriptorEnd(buf, dataEnd, centralOffset, { crc, compressedSize, uncompressedSize })
    : dataEnd;
  return { dataStart, dataEnd, recordEnd };
}

/**
 * Read a ZIP archive into memory and return text members only.
 * Never writes extracted files to disk. Rejects traversal, symlinks (via external attrs when present),
 * oversized entries, and zip bombs via aggregate uncompressed limits.
 * Per-call limits may only reduce these built-in ceilings; invalid or larger values are rejected.
 */
export async function readZipTextMembers(archivePath, options = {}) {
  const limits = normalizeLimits(options);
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
  const localRanges = [];
  const normalizedPaths = new Map();

  for (let index = 0; index < totalEntries; index += 1) {
    if (cursor + 46 > centralEnd || readU32(buf, cursor) !== 0x02014b50) {
      throw new Error('ZIP central directory is corrupt.');
    }
    const flags = readU16(buf, cursor + 8);
    const compression = readU16(buf, cursor + 10);
    const crc = readU32(buf, cursor + 16);
    const compressedSize = readU32(buf, cursor + 20);
    const uncompressedSize = readU32(buf, cursor + 24);
    const nameLen = readU16(buf, cursor + 28);
    const extraLen = readU16(buf, cursor + 30);
    const commentLen = readU16(buf, cursor + 32);
    const externalAttrs = readU32(buf, cursor + 38);
    const localHeaderOffset = readU32(buf, cursor + 42);
    const recordEnd = cursor + 46 + nameLen + extraLen + commentLen;
    if (recordEnd > centralEnd) throw new Error('ZIP central directory record exceeds its declared bounds.');
    const nameStart = cursor + 46;
    const nameEnd = nameStart + nameLen;
    const extraStart = nameEnd;
    const extraEnd = extraStart + extraLen;
    validateExtraFields(buf.subarray(extraStart, extraEnd), 'central directory');
    const nameBytes = buf.subarray(nameStart, nameEnd);
    const name = decodeZipName(nameBytes, flags);
    const zipPath = normalizeZipPath(name);
    cursor = recordEnd;

    const localRecord = validateLocalRecord(buf, {
      localHeaderOffset,
      centralOffset,
      nameBytes,
      flags,
      compression,
      crc,
      compressedSize,
      uncompressedSize
    });
    if (localRanges.some((range) =>
      localHeaderOffset < range.end && range.start < localRecord.recordEnd
    )) {
      throw new Error('ZIP local file records overlap.');
    }
    localRanges.push({ start: localHeaderOffset, end: localRecord.recordEnd });

    if (!zipPath) {
      skipped.push({ file: name, reason: 'Unsafe ZIP path rejected (empty, traversal or absolute path).' });
      continue;
    }
    registerZipPath(zipPath, normalizedPaths);
    if (zipPath.isDirectory) continue; // directory entry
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
    const compressed = buf.subarray(localRecord.dataStart, localRecord.dataEnd);
    const remainingTotal = limits.maxUncompressedTotal - uncompressedTotal;
    if (remainingTotal <= 0) {
      skipped.push({ file: name, reason: 'ZIP uncompressed total size limit reached.' });
      continue;
    }
    const outputLimit = Math.min(limits.maxUncompressedFile, remainingTotal);
    let raw;
    try {
      raw = compression === 0
        ? compressed
        : await inflateRawBounded(compressed, outputLimit);
    } catch (error) {
      // Preserve output already emitted before a malformed or oversized member failed.
      uncompressedTotal += error?.outputBytes ?? 0;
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
    // Charge all produced bytes before validating metadata or content.
    uncompressedTotal += raw.length;
    if (raw.length > limits.maxUncompressedFile) {
      skipped.push({ file: name, reason: 'Decompressed ZIP entry exceeds size limit.' });
      continue;
    }
    if (raw.length > remainingTotal) {
      skipped.push({ file: name, reason: 'ZIP uncompressed total size limit reached.' });
      continue;
    }
    if (raw.length !== uncompressedSize) {
      skipped.push({ file: name, reason: 'ZIP decompressed size does not match its declared size.' });
      continue;
    }
    if (crc32(raw) !== crc) {
      skipped.push({ file: name, reason: 'ZIP member CRC32 checksum does not match its content.' });
      continue;
    }
    if (raw.includes(0)) {
      skipped.push({ file: name, reason: 'Binary ZIP member skipped.' });
      continue;
    }
    members.push({ filePath: zipPath.filePath, content: raw.toString('utf8') });
  }

  if (cursor !== centralEnd) throw new Error('ZIP central directory size does not match its entries.');
  return { members, skipped, archivePath: absolute };
}
