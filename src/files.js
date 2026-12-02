import fs from 'node:fs/promises';
import path from 'node:path';
import { compareCodeUnits } from './order.js';
import { readRegularFile } from './safe-fs.js';
import { MAX_FILE_BYTES } from './limits.js';
export { MAX_FILE_BYTES };

export const MAX_DIRECTORY_ENTRIES = 100000;
export const MAX_DIRECTORY_ENTRIES_LIMIT = 1000000;
export const MAX_TOTAL_SCAN_BYTES = 128 * 1024 * 1024;
export const MAX_TOTAL_SCAN_BYTES_LIMIT = 512 * 1024 * 1024;
export const SKIP_DIRS = new Set(['.git', 'node_modules', '.venv', 'venv', '__pycache__', 'dist', 'build', '.next', '.cache']);

export function createCollectionBudget(options = {}) {
  const maxFiles = Number.isInteger(options.maxFiles) ? options.maxFiles : 5000;
  const maxDirectories = Number.isInteger(options.maxDirectories) ? options.maxDirectories : 10000;
  const maxEntries = options.maxEntries ?? MAX_DIRECTORY_ENTRIES;
  const maxTotalBytes = options.maxTotalBytes ?? MAX_TOTAL_SCAN_BYTES;
  if (
    maxFiles < 1 ||
    maxDirectories < 1 ||
    !Number.isSafeInteger(maxEntries) ||
    maxEntries < 1 ||
    maxEntries > MAX_DIRECTORY_ENTRIES_LIMIT ||
    !Number.isSafeInteger(maxTotalBytes) ||
    maxTotalBytes < 1 ||
    maxTotalBytes > MAX_TOTAL_SCAN_BYTES_LIMIT
  ) {
    throw new Error('File and directory limits must be positive; maxEntries cannot exceed ' + MAX_DIRECTORY_ENTRIES_LIMIT + ' and maxTotalBytes cannot exceed ' + MAX_TOTAL_SCAN_BYTES_LIMIT + '.');
  }
  return {
    maxFiles,
    filesVisited: 0,
    maxDirectories,
    directoriesVisited: 0,
    directoriesSeen: new Set(),
    maxEntries,
    entriesVisited: 0,
    entriesExhausted: false,
    maxTotalBytes,
    bytesVisited: 0,
    bytesExhausted: false
  };
}

function isCollectionBudget(budget, expected) {
  return Boolean(
    budget &&
    budget.maxFiles === expected.maxFiles &&
    budget.maxDirectories === expected.maxDirectories &&
    budget.maxEntries === expected.maxEntries &&
    budget.maxTotalBytes === expected.maxTotalBytes &&
    Number.isSafeInteger(budget.bytesVisited) &&
    budget.bytesVisited >= 0 &&
    budget.bytesVisited <= budget.maxTotalBytes &&
    typeof budget.bytesExhausted === 'boolean' &&
    Number.isSafeInteger(budget.filesVisited) &&
    budget.filesVisited >= 0 &&
    budget.filesVisited <= budget.maxFiles &&
    Number.isSafeInteger(budget.directoriesVisited) &&
    budget.directoriesVisited >= 0 &&
    budget.directoriesVisited <= budget.maxDirectories &&
    budget.directoriesSeen instanceof Set &&
    budget.directoriesSeen.size === budget.directoriesVisited &&
    Number.isSafeInteger(budget.entriesVisited) &&
    budget.entriesVisited >= 0 &&
    budget.entriesVisited <= budget.maxEntries &&
    typeof budget.entriesExhausted === 'boolean'
  );
}
const TEXT_EXTENSIONS = new Set(['.md', '.mdx', '.txt', '.json', '.jsonc', '.json5', '.yml', '.yaml', '.toml', '.ini', '.cfg', '.conf', '.properties', '.env', '.sh', '.bash', '.zsh', '.fish', '.ps1', '.psm1', '.psd1', '.bat', '.cmd', '.js', '.mjs', '.cjs', '.ts', '.tsx', '.jsx', '.vue', '.svelte', '.py', '.rb', '.pl', '.php', '.go', '.rs', '.java', '.kt', '.scala', '.lua', '.r', '.ex', '.exs', '.swift', '.dart', '.c', '.h', '.cc', '.cpp', '.cs', '.sql', '.tf', '.tfvars', '.hcl', '.kts', '.gradle', '.mdc', '.pem', '.key', '.crt', '.cer', '.html', '.xml', '.svg', '.css', '.scss', '.less', '.ipynb']);
const TEXT_FILENAMES = new Set([
  '.env', '.npmrc', '.pypirc', '.netrc', '.bashrc', '.zshrc', '.profile', '.envrc', '.pgpass', '.my.cnf', '.secrets',
  '.gitignore', '.gitmodules', '.dockerignore', 'dockerfile', 'containerfile',
  'makefile', 'procfile', 'justfile', 'gemfile', 'rakefile', 'taskfile', 'vagrantfile', 'brewfile', 'id_rsa', 'id_ed25519', 'id_ecdsa', 'id_dsa', 'credentials', 'private_key', 'privatekey'
]);

function isSupportedTextFile(name) {
  const normalized = name.toLowerCase();
  return normalized === 'skill.md' ||
    TEXT_FILENAMES.has(normalized) ||
    normalized.startsWith('.env.') ||
    TEXT_EXTENSIONS.has(path.extname(normalized));
}
async function exists(filePath) {
  try { await fs.access(filePath); return true; } catch { return false; }
}

function isWithinDirectory(root, target) {
  const relative = path.relative(root, target);
  return relative === '' || (relative !== '..' && !relative.startsWith(`..${path.sep}`) && !path.isAbsolute(relative));
}

async function isSafeDirectory(directory, limits, skipped) {
  if (!limits.boundaryRoot) return true;
  try {
    const [canonical, stat] = await Promise.all([fs.realpath(directory), fs.lstat(directory)]);
    if (stat.isSymbolicLink() || !stat.isDirectory() || !isWithinDirectory(limits.boundaryRoot, canonical)) {
      skipped.push({ file: directory, reason: 'Directory escaped the scan root or changed into a symbolic link.' });
      return false;
    }
    return true;
  } catch (error) {
    skipped.push({ file: directory, reason: `Cannot safely inspect directory: ${error.message}` });
    return false;
  }
}

async function readDirectoryEntries(directory, budget, skipped) {
  if (budget.entriesExhausted) return null;
  const entries = [];
  try {
    const handle = await fs.opendir(directory);
    for await (const entry of handle) {
      if (budget.entriesVisited >= budget.maxEntries) {
        budget.entriesExhausted = true;
        skipped.push({
          file: directory,
          reason: 'Directory entry limit (' + budget.maxEntries + ') reached; this directory and remaining filesystem paths were not scanned.'
        });
        return null;
      }
      budget.entriesVisited += 1;
      entries.push(entry);
    }
  } catch (error) {
    skipped.push({ file: directory, reason: 'Cannot read directory: ' + error.message });
    return null;
  }
  entries.sort((a, b) => compareCodeUnits(a.name, b.name));
  return entries;
}

async function walk(directory, found, skipped, mode, limits, depth = 0) {
  const { budget } = limits;
  if (budget.entriesExhausted) return;
  if (depth > limits.maxDepth) {
    skipped.push({ file: directory, reason: 'Directory depth limit (' + limits.maxDepth + ') reached.' });
    return;
  }
  if (!budget.directoriesSeen.has(directory)) {
    if (budget.directoriesVisited >= budget.maxDirectories) {
      skipped.push({ file: directory, reason: 'Directory limit (' + budget.maxDirectories + ') reached.' });
      return;
    }
    budget.directoriesSeen.add(directory);
    budget.directoriesVisited += 1;
  }
  if (budget.filesVisited >= budget.maxFiles) {
    skipped.push({ file: directory, reason: 'File limit (' + budget.maxFiles + ') reached; directory was not scanned.' });
    return;
  }
  if (!(await isSafeDirectory(directory, limits, skipped))) return;
  const entries = await readDirectoryEntries(directory, budget, skipped);
  if (!entries) return;
  for (const entry of entries) {
    if (budget.entriesExhausted) return;
    if (budget.filesVisited >= budget.maxFiles) {
      skipped.push({ file: directory, reason: 'File limit (' + budget.maxFiles + ') reached.' });
      return;
    }
    const absolute = path.join(directory, entry.name);
    if (entry.isSymbolicLink()) {
      skipped.push({ file: absolute, reason: 'Symbolic link was not followed.' });
    } else if (entry.isDirectory()) {
      const excluded = mode === 'all' ? entry.name === '.git' : SKIP_DIRS.has(entry.name);
      if (!excluded) await walk(absolute, found, skipped, mode, limits, depth + 1);
      else if (mode !== 'all' && entry.name !== '.git') {
        skipped.push({ file: absolute, reason: 'Directory excluded by scan policy; inspect it separately if it contains executable skill content.' });
      }
    } else if (entry.isFile() && (mode === 'all' || isSupportedTextFile(entry.name))) {
      found.push(absolute);
      budget.filesVisited += 1;
    } else if (entry.isFile() && mode !== 'all') {
      skipped.push({ file: absolute, reason: 'Unsupported file type; text analysis did not inspect this file.' });
    }
  }
}

async function findSkillDirectories(directory, found, skipped, limits, depth = 0) {
  const { budget } = limits;
  if (budget.entriesExhausted) return;
  if (budget.filesVisited >= budget.maxFiles) {
    skipped.push({ file: directory, reason: 'File limit (' + budget.maxFiles + ') reached; skill discovery stopped.' });
    return;
  }
  if (depth > limits.maxDepth) {
    skipped.push({ file: directory, reason: 'Directory depth limit (' + limits.maxDepth + ') reached.' });
    return;
  }
  if (!budget.directoriesSeen.has(directory)) {
    if (budget.directoriesVisited >= budget.maxDirectories) {
      skipped.push({ file: directory, reason: 'Directory limit (' + budget.maxDirectories + ') reached.' });
      return;
    }
    budget.directoriesSeen.add(directory);
    budget.directoriesVisited += 1;
  }
  if (!(await isSafeDirectory(directory, limits, skipped))) return;
  const entries = await readDirectoryEntries(directory, budget, skipped);
  if (!entries) return;
  if (entries.some((entry) => entry.isFile() && entry.name.toLowerCase() === 'skill.md')) {
    found.push(directory);
    return;
  }
  for (const entry of entries) {
    if (budget.entriesExhausted || budget.filesVisited >= budget.maxFiles) return;
    const absolute = path.join(directory, entry.name);
    if (entry.isSymbolicLink()) {
      skipped.push({ file: absolute, reason: 'Symbolic link was not followed.' });
    } else if (entry.isDirectory() && !SKIP_DIRS.has(entry.name)) {
      await findSkillDirectories(absolute, found, skipped, limits, depth + 1);
    } else if (entry.isDirectory() && entry.name !== '.git') {
      skipped.push({ file: absolute, reason: 'Directory excluded by skill discovery policy.' });
    }
  }
}

export async function collectFiles(inputPaths, options = {}) {
  const maxFiles = Number.isInteger(options.maxFiles) ? options.maxFiles : options.budget?.maxFiles ?? 5000;
  const maxDirectories = Number.isInteger(options.maxDirectories) ? options.maxDirectories : options.budget?.maxDirectories ?? 10000;
  const maxDepth = Number.isInteger(options.maxDepth) ? options.maxDepth : 40;
  const maxFileBytes = options.maxFileBytes ?? MAX_FILE_BYTES;
  const maxEntries = options.maxEntries ?? options.budget?.maxEntries ?? MAX_DIRECTORY_ENTRIES;
  const maxTotalBytes = options.maxTotalBytes ?? options.budget?.maxTotalBytes ?? MAX_TOTAL_SCAN_BYTES;
  if (
    maxFiles < 1 ||
    maxDirectories < 1 ||
    maxDepth < 0 ||
    !Number.isSafeInteger(maxFileBytes) ||
    maxFileBytes < 1 ||
    !Number.isSafeInteger(maxEntries) ||
    maxEntries < 1 ||
    maxEntries > MAX_DIRECTORY_ENTRIES_LIMIT ||
    !Number.isSafeInteger(maxTotalBytes) ||
    maxTotalBytes < 1 ||
    maxTotalBytes > MAX_TOTAL_SCAN_BYTES_LIMIT
  ) {
    throw new Error('File and directory limits must be positive; maxEntries cannot exceed ' + MAX_DIRECTORY_ENTRIES_LIMIT + ' and maxTotalBytes cannot exceed ' + MAX_TOTAL_SCAN_BYTES_LIMIT + '.');
  }
  const budget = options.budget ?? createCollectionBudget({ maxFiles, maxDirectories, maxEntries, maxTotalBytes });
  if (!isCollectionBudget(budget, { maxFiles, maxDirectories, maxEntries, maxTotalBytes })) {
    throw new Error('Invalid shared filesystem collection budget.');
  }
  const found = [];
  const skipped = [];
  const roots = [];
  const rootBoundaries = [];

  for (const input of inputPaths.length ? inputPaths : ['.']) {
    const absolute = path.resolve(input);
    if (budget.bytesExhausted) {
      skipped.push({ file: absolute, reason: 'Total scan byte limit (' + budget.maxTotalBytes + ' bytes) reached; path was not scanned.' });
      continue;
    }
    if (!(await exists(absolute))) {
      skipped.push({ file: input, reason: 'Path does not exist.' });
      continue;
    }
    const stat = await fs.lstat(absolute);
    if (stat.isSymbolicLink()) {
      skipped.push({ file: input, reason: 'Symbolic links are not followed.' });
      continue;
    }
    const boundaryRoot = stat.isDirectory()
      ? await fs.realpath(absolute)
      : await fs.realpath(path.dirname(absolute));
    roots.push(absolute);
    rootBoundaries.push({ inputPath: absolute, boundaryRoot });
    if (stat.isFile()) {
      if (budget.filesVisited >= budget.maxFiles) {
        skipped.push({ file: input, reason: 'File limit (' + budget.maxFiles + ') reached.' });
        continue;
      }
      if (isSupportedTextFile(path.basename(absolute))) {
        found.push(absolute);
        budget.filesVisited += 1;
      } else {
        skipped.push({ file: absolute, reason: 'Unsupported file type; text analysis did not inspect this file.' });
      }
      continue;
    }
    if (!stat.isDirectory()) continue;
    if (budget.entriesExhausted) {
      skipped.push({ file: absolute, reason: 'Directory entry limit (' + budget.maxEntries + ') reached; path was not scanned.' });
      continue;
    }
    if (budget.filesVisited >= budget.maxFiles) {
      skipped.push({ file: absolute, reason: 'File limit (' + budget.maxFiles + ') reached; path was not scanned.' });
      continue;
    }

    const limits = { maxDepth, boundaryRoot, budget };
    const rootSkill = path.join(absolute, 'SKILL.md');
    if (await exists(rootSkill)) {
      await walk(absolute, found, skipped, 'text', limits);
    } else {
      const skillDirectories = [];
      await findSkillDirectories(absolute, skillDirectories, skipped, limits);
      if (skillDirectories.length) {
        for (const skillDirectory of skillDirectories) {
          await walk(skillDirectory, found, skipped, 'text', limits);
        }
      } else {
        // Useful fallback for explicitly supplied folders that are not Agent Skills bundles.
        await walk(absolute, found, skipped, 'text', limits);
      }
    }
  }

  const unique = [...new Set(found)];
  const files = [];
  for (let index = 0; index < unique.length; index += 1) {
    const filePath = unique[index];
    if (budget.bytesExhausted) {
      skipped.push({ file: filePath, reason: 'Total scan byte limit (' + budget.maxTotalBytes + ' bytes) reached; file was not scanned.' });
      continue;
    }
    try {
      const boundary = rootBoundaries
        .filter((item) => {
          const relative = path.relative(item.inputPath, filePath);
          return relative === '' || (relative !== '..' && !relative.startsWith('..' + path.sep) && !path.isAbsolute(relative));
        })
        .sort((a, b) => b.inputPath.length - a.inputPath.length)[0];
      const remainingBytes = budget.maxTotalBytes - budget.bytesVisited;
      const result = await readRegularFile(filePath, {
        maxBytes: Math.min(maxFileBytes, remainingBytes),
        allowedRoot: boundary?.boundaryRoot
      });
      if (result.oversized) {
        if (result.stat.size > maxFileBytes) {
          skipped.push({ file: filePath, reason: 'File exceeds ' + maxFileBytes + ' bytes.' });
          continue;
        }
        budget.bytesExhausted = true;
        const remainingFiles = unique.length - index - 1;
        skipped.push({
          file: filePath,
          reason: 'Total scan byte limit (' + budget.maxTotalBytes + ' bytes) reached; this file and ' + remainingFiles + ' remaining file(s) were not scanned.'
        });
        break;
      }
      budget.bytesVisited += result.bytes.length;
      if (budget.bytesVisited >= budget.maxTotalBytes) budget.bytesExhausted = true;
      const content = result.bytes.toString('utf8');
      if (content.includes('\u0000')) {
        skipped.push({ file: filePath, reason: 'Binary or null-byte content was skipped.' });
        continue;
      }
      files.push({ filePath, content });
    } catch (error) {
      skipped.push({ file: filePath, reason: 'Cannot safely read file: ' + error.message });
    }
  }

  const uniqueSkipped = [...new Map(skipped.map((item) => [item.file + ':' + item.reason, item])).values()];
  return { files, skipped: uniqueSkipped, roots };
}

export async function collectBundlePaths(root, options = {}) {
  const budget = createCollectionBudget({
    maxFiles: options.maxFiles ?? 10000,
    maxDirectories: options.maxDirectories ?? 10000,
    maxEntries: options.maxEntries ?? MAX_DIRECTORY_ENTRIES
  });
  const absolute = path.resolve(root);
  const stat = await fs.lstat(absolute);
  if (stat.isSymbolicLink()) throw new Error('Refusing to create an integrity lock through a symbolic link.');
  const directory = stat.isDirectory() ? absolute : path.dirname(absolute);
  const boundaryRoot = stat.isDirectory()
    ? await fs.realpath(absolute)
    : await fs.realpath(path.dirname(absolute));
  const files = [];
  const skipped = [];
  if (stat.isFile()) {
    files.push(absolute);
    budget.filesVisited += 1;
  } else {
    await walk(directory, files, skipped, 'all', {
      maxDepth: options.maxDepth ?? 40,
      boundaryRoot,
      budget
    });
  }
  return { root: directory, boundaryRoot, files, skipped };
}
