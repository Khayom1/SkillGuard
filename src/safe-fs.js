import fs from 'node:fs/promises';
import path from 'node:path';
import { constants } from 'node:fs';
import { randomBytes } from 'node:crypto';

function isWithinDirectory(root, target) {
  const relative = path.relative(root, target);
  return relative === '' || (relative !== '..' && !relative.startsWith('..' + path.sep) && !path.isAbsolute(relative));
}

function publicStat(stat) {
  return {
    size: Number(stat.size),
    mode: Number(stat.mode),
    dev: Number(stat.dev),
    ino: Number(stat.ino),
    mtimeMs: Number(stat.mtimeNs) / 1e6,
    ctimeMs: Number(stat.ctimeNs) / 1e6
  };
}

/**
 * Read a regular file through an already-open file descriptor.
 *
 * O_NOFOLLOW, inode checks, canonical-root checks, and nanosecond metadata
 * comparisons reduce common symlink-swap and file-mutation risks. This remains
 * defense in depth; scan untrusted bundles in an isolated environment.
 */
export async function readRegularFile(filePath, options = {}) {
  const maxBytes = options.maxBytes ?? Number.MAX_SAFE_INTEGER;
  if (!Number.isSafeInteger(maxBytes) || maxBytes < 0) {
    throw new Error('maxBytes must be a non-negative safe integer.');
  }

  const allowedRoot = options.allowedRoot ? await fs.realpath(options.allowedRoot) : null;
  const canonicalBefore = await fs.realpath(filePath);
  if (allowedRoot && !isWithinDirectory(allowedRoot, canonicalBefore)) {
    throw new Error('Refusing to read a file outside the scan root.');
  }

  const before = await fs.lstat(filePath, { bigint: true });
  if (before.isSymbolicLink()) {
    throw new Error('Refusing to read a symbolic link.');
  }
  if (!before.isFile()) {
    throw new Error('Refusing to read a non-regular file.');
  }

  let flags = constants.O_RDONLY;
  if (Number.isInteger(constants.O_NOFOLLOW)) flags |= constants.O_NOFOLLOW;
  if (Number.isInteger(constants.O_NONBLOCK)) flags |= constants.O_NONBLOCK;

  const handle = await fs.open(filePath, flags);
  try {
    const opened = await handle.stat({ bigint: true });
    if (!opened.isFile() || opened.dev !== before.dev || opened.ino !== before.ino) {
      throw new Error('File identity changed while opening; retry the operation.');
    }
    if (
      opened.size !== before.size ||
      opened.mtimeNs !== before.mtimeNs ||
      opened.ctimeNs !== before.ctimeNs
    ) {
      throw new Error('File changed while opening; retry the operation.');
    }
    if (opened.size > BigInt(Number.MAX_SAFE_INTEGER)) {
      throw new Error('File size is not a safe integer.');
    }
    if (opened.size > BigInt(maxBytes)) {
      return { oversized: true, stat: publicStat(opened), bytes: null };
    }

    const bytes = Buffer.alloc(Number(opened.size));
    let offset = 0;
    while (offset < bytes.length) {
      const { bytesRead } = await handle.read(bytes, offset, bytes.length - offset, offset);
      if (bytesRead === 0) {
        throw new Error('File was truncated while being read; retry the operation.');
      }
      offset += bytesRead;
    }

    const after = await handle.stat({ bigint: true });
    const pathAfter = await fs.lstat(filePath, { bigint: true });
    const canonicalAfter = await fs.realpath(filePath);
    if (
      !after.isFile() ||
      after.dev !== opened.dev ||
      after.ino !== opened.ino ||
      after.size !== opened.size ||
      after.mtimeNs !== opened.mtimeNs ||
      after.ctimeNs !== opened.ctimeNs ||
      pathAfter.isSymbolicLink() ||
      !pathAfter.isFile() ||
      pathAfter.dev !== opened.dev ||
      pathAfter.ino !== opened.ino ||
      pathAfter.size !== opened.size ||
      pathAfter.mtimeNs !== opened.mtimeNs ||
      pathAfter.ctimeNs !== opened.ctimeNs ||
      (allowedRoot && !isWithinDirectory(allowedRoot, canonicalAfter)) ||
      canonicalBefore !== canonicalAfter
    ) {
      throw new Error('File changed while being read; retry the operation.');
    }

    return { oversized: false, stat: publicStat(after), bytes };
  } finally {
    await handle.close();
  }
}


function sameFileIdentity(left, right) {
  return left.dev === right.dev && left.ino === right.ino;
}

function isWithinDirectory(root, target) {
  const relative = path.relative(root, target);
  return relative === '' || (relative !== '..' && !relative.startsWith('..' + path.sep) && !path.isAbsolute(relative));
}

async function canonicalizePathCandidate(filePath) {
  const absolute = path.resolve(filePath);
  try {
    return await fs.realpath(absolute);
  } catch (error) {
    if (error.code !== 'ENOENT' && error.code !== 'ENOTDIR') throw error;
    const parent = path.dirname(absolute);
    if (parent === absolute) throw error;
    const canonicalParent = await canonicalizePathCandidate(parent);
    return path.join(canonicalParent, path.basename(absolute));
  }
}

/**
 * Refuse an output path that resolves to an input path.
 *
 * Resolving the nearest existing ancestor also detects aliases through
 * symlinked parent directories when the output's final component is new.
 */
export async function assertOutputDoesNotAliasInputs(filePath, inputPaths = [], options = {}) {
  if (typeof filePath !== 'string' || !filePath) throw new TypeError('Output path must be a non-empty string.');
  if (!Array.isArray(inputPaths)) throw new TypeError('inputPaths must be an array.');
  const output = await canonicalizePathCandidate(filePath);
  let outputExists = false;
  try {
    await fs.lstat(path.resolve(filePath));
    outputExists = true;
  } catch (error) {
    if (error.code !== 'ENOENT' && error.code !== 'ENOTDIR') throw error;
  }

  for (const inputPath of inputPaths) {
    if (typeof inputPath !== 'string' || !inputPath) continue;
    const absoluteInput = path.resolve(inputPath);
    const input = await canonicalizePathCandidate(absoluteInput);
    if (output === input) {
      throw new Error(`Refusing to overwrite input path "${inputPath}" with output.`);
    }
    let stat;
    try {
      stat = await fs.stat(absoluteInput);
    } catch (error) {
      if (error.code === 'ENOENT' || error.code === 'ENOTDIR') continue;
      throw error;
    }
    if (
      stat.isDirectory() &&
      isWithinDirectory(input, output) &&
      (outputExists || options.rejectWithinDirectories === true)
    ) {
      throw new Error(`Refusing to write output inside input directory "${inputPath}".`);
    }
  }
}

/**
 * Write output without following a final-component symlink.
 *
 * New files are created exclusively. Existing regular files are replaced
 * atomically from a same-directory temporary file, so hard-linked aliases
 * are not modified in place.
 */
export async function writeRegularFile(filePath, data, options = {}) {
  const absolute = path.resolve(filePath);
  if (options.inputPaths !== undefined) {
    await assertOutputDoesNotAliasInputs(absolute, options.inputPaths, options);
  }
  const parent = await fs.realpath(path.dirname(absolute));
  const parentBefore = await fs.stat(parent, { bigint: true });
  if (!parentBefore.isDirectory()) throw new Error('Output parent is not a directory.');
  const target = path.join(parent, path.basename(absolute));
  const bytes = Buffer.isBuffer(data) || data instanceof Uint8Array
    ? Buffer.from(data)
    : typeof data === 'string'
      ? Buffer.from(data, options.encoding ?? 'utf8')
      : (() => { throw new TypeError('Output data must be a string or byte array.'); })();

  let existing = null;
  try {
    existing = await fs.lstat(target, { bigint: true });
  } catch (error) {
    if (error.code !== 'ENOENT') throw error;
  }
  if (existing && (existing.isSymbolicLink() || !existing.isFile())) {
    throw new Error(existing.isSymbolicLink()
      ? 'Refusing to write a symbolic link.'
      : 'Refusing to write a non-regular file.');
  }
  if (existing && (existing.mode & 0o222n) === 0n) {
    throw new Error('Refusing to replace a read-only output file.');
  }

  const requestedMode = options.mode ?? (existing ? Number(existing.mode & 0o777n) : 0o666);
  if (!Number.isInteger(requestedMode) || requestedMode < 0 || requestedMode > 0o777) {
    throw new Error('mode must be a permission value between 0 and 0777.');
  }
  const mode = existing ? requestedMode : requestedMode & ~process.umask();
  const noFollow = Number.isInteger(constants.O_NOFOLLOW) ? constants.O_NOFOLLOW : 0;
  let handle = null;
  let tempPath = null;
  let createdTarget = false;
  let createdIdentity = null;

  try {
    if (!existing) {
      const flags = constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | noFollow;
      handle = await fs.open(target, flags, mode);
      createdTarget = true;
      createdIdentity = await handle.stat({ bigint: true });
      if (!createdIdentity.isFile()) throw new Error('Created output is not a regular file.');
      await handle.writeFile(bytes);
      await handle.sync();
      const after = await handle.stat({ bigint: true });
      const pathAfter = await fs.lstat(target, { bigint: true });
      const parentAfter = await fs.stat(parent, { bigint: true });
      if (
        !sameFileIdentity(createdIdentity, after) ||
        !sameFileIdentity(createdIdentity, pathAfter) ||
        pathAfter.isSymbolicLink() ||
        !pathAfter.isFile() ||
        !sameFileIdentity(parentBefore, parentAfter)
      ) {
        throw new Error('Output file changed while being written; retry the operation.');
      }
      await handle.close();
      handle = null;
      return { bytesWritten: bytes.length };
    }

    tempPath = path.join(parent, `.skillguard-${process.pid}-${randomBytes(8).toString('hex')}.tmp`);
    const flags = constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | noFollow;
    handle = await fs.open(tempPath, flags, 0o600);
    await handle.writeFile(bytes);
    await handle.chmod(mode);
    await handle.sync();
    const tempStat = await handle.stat({ bigint: true });
    if (!tempStat.isFile()) throw new Error('Temporary output is not a regular file.');
    await handle.close();
    handle = null;

    const parentAfter = await fs.stat(parent, { bigint: true });
    if (!sameFileIdentity(parentBefore, parentAfter)) {
      throw new Error('Output directory changed while being written; retry the operation.');
    }
    let current = null;
    try {
      current = await fs.lstat(target, { bigint: true });
    } catch (error) {
      if (error.code !== 'ENOENT') throw error;
    }
    if (!current || current.isSymbolicLink() || !current.isFile() || !sameFileIdentity(existing, current)) {
      throw new Error('Output file changed while being written; refusing to replace it.');
    }
    if (options.inputPaths !== undefined) {
      await assertOutputDoesNotAliasInputs(absolute, options.inputPaths, options);
    }
    await fs.rename(tempPath, target);
    tempPath = null;
    const final = await fs.lstat(target, { bigint: true });
    if (final.isSymbolicLink() || !final.isFile() || !sameFileIdentity(tempStat, final)) {
      throw new Error('Output file changed after being written; retry the operation.');
    }
    return { bytesWritten: bytes.length };
  } catch (error) {
    if (handle) {
      await handle.close().catch(() => {});
      handle = null;
    }
    if (createdTarget && createdIdentity) {
      try {
        const current = await fs.lstat(target, { bigint: true });
        if (current.isFile() && !current.isSymbolicLink() && sameFileIdentity(createdIdentity, current)) {
          await fs.unlink(target);
        }
      } catch (cleanupError) {
        if (cleanupError.code !== 'ENOENT') { /* preserve the original error */ }
      }
    }
    throw error;
  } finally {
    if (handle) await handle.close().catch(() => {});
    if (tempPath) await fs.unlink(tempPath).catch(() => {});
  }
}
