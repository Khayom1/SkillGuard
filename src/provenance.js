import fs from 'node:fs/promises';
import path from 'node:path';
import crypto from 'node:crypto';
import { VERSION } from './version.js';
import { readRegularFile } from './safe-fs.js';
import { sanitizeAndRedactText } from './sanitize.js';

async function readSmallFile(filePath, allowedRoot, maxBytes = 4096) {
  try {
    const result = await readRegularFile(filePath, { maxBytes, allowedRoot });
    if (result.oversized || result.stat.size < 1) return null;
    return result.bytes.toString('utf8');
  } catch {
    return null;
  }
}

function insideDir(root, candidate) {
  const relative = path.relative(path.resolve(root), path.resolve(candidate));
  return relative === '' || (relative !== '..' && !relative.startsWith('..' + path.sep) && !path.isAbsolute(relative));
}

/**
 * Read HEAD from a local .git directory. Never runs git and never contacts a remote.
 */
export async function readLocalGitRevision(startPath) {
  let current = path.resolve(startPath);
  for (let depth = 0; depth < 8; depth += 1) {
    let canonicalCurrent;
    try {
      canonicalCurrent = await fs.realpath(current);
    } catch {
      canonicalCurrent = current;
    }
    const gitPath = path.join(canonicalCurrent, '.git');
    let gitDir = null;
    try {
      const stat = await fs.lstat(gitPath);
      if (stat.isDirectory()) {
        const candidate = await fs.realpath(gitPath);
        if (insideDir(canonicalCurrent, candidate)) gitDir = candidate;
      } else if (stat.isFile()) {
        const pointer = await readSmallFile(gitPath, canonicalCurrent);
        const match = pointer && /^gitdir:\s*(.+)\s*$/m.exec(pointer);
        if (match) {
          const candidate = path.resolve(canonicalCurrent, match[1].trim());
          if (insideDir(canonicalCurrent, candidate)) {
            const candidateStat = await fs.lstat(candidate);
            if (candidateStat.isDirectory()) {
              const canonicalGitDir = await fs.realpath(candidate);
              if (insideDir(canonicalCurrent, canonicalGitDir)) gitDir = canonicalGitDir;
            }
          }
        }
      }
    } catch {
      gitDir = null;
    }
    if (gitDir) {
      const head = await readSmallFile(path.join(gitDir, 'HEAD'), gitDir);
      if (!head) return null;
      const trimmed = head.trim();
      if (/^[0-9a-f]{40}$/i.test(trimmed)) return { commit: trimmed.toLowerCase(), ref: null, source: 'local-git' };
      const refMatch = /^ref:\s*([^\s]+)$/.exec(trimmed);
      if (!refMatch) return null;
      const ref = refMatch[1];
      if (ref.includes('..') || path.isAbsolute(ref)) return null;
      const refFile = path.resolve(gitDir, ref);
      if (!insideDir(gitDir, refFile)) return null;
      const commitText = (await readSmallFile(refFile, gitDir) ?? '').trim();
      const commit = /^[0-9a-f]{40}$/i.test(commitText) ? commitText.toLowerCase() : null;
      return { commit, ref: sanitizeAndRedactText(ref).slice(0, 256), source: 'local-git' };
    }
    const parent = path.dirname(canonicalCurrent);
    if (parent === canonicalCurrent) return null;
    current = parent;
  }
  return null;
}

export async function buildProvenance({ roots = [], files = [] } = {}) {
  const start = roots[0] ? path.resolve(roots[0]) : process.cwd();
  let gitRoot = start;
  try {
    const stat = await fs.stat(start);
    if (!stat.isDirectory()) gitRoot = path.dirname(start);
  } catch {
    gitRoot = process.cwd();
  }
  const git = await readLocalGitRevision(gitRoot);
  if (!Array.isArray(files)) throw new TypeError('files must be an array.');
  const sourceFiles = files;
  const contentHashes = [];
  for (const file of sourceFiles.slice(0, 2000)) {
    const text = String(file.content ?? '');
    contentHashes.push({
      file: sanitizeAndRedactText(String(file.filePath ?? '').split(path.sep).join('/')).slice(0, 2048),
      sha256: crypto.createHash('sha256').update(text).digest('hex'),
      bytes: Buffer.byteLength(text)
    });
  }
  return {
    scannedAt: new Date().toISOString(),
    scannerVersion: VERSION,
    git,
    contentHashes,
    contentHashesTruncated: sourceFiles.length > contentHashes.length,
    contentHashesOmitted: Math.max(0, sourceFiles.length - contentHashes.length),
    notes: [
      'Hashes cover inspected text exactly as scanned. They are not a signed attestation of original on-disk bytes.',
      'The Git revision is read from a local .git directory only. No remote is contacted.',
      'A clean scan is not a safety certification.'
    ]
  };
}
