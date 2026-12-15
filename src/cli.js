#!/usr/bin/env node
import fs from 'node:fs/promises';
import { realpathSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { VERSION } from './version.js';
import { analyzeFileDetailed, createReport, DEFAULT_MAX_FINDINGS, MAX_FINDINGS_LIMIT } from './analyze.js';
import { collectFiles, createCollectionBudget, MAX_DIRECTORY_ENTRIES, MAX_DIRECTORY_ENTRIES_LIMIT, MAX_TOTAL_SCAN_BYTES, MAX_TOTAL_SCAN_BYTES_LIMIT } from './files.js';
import { formatText, toMarkdown, toSarif } from './reporters.js';
import { SEVERITY_ORDER } from './rules.js';
import { createIntegrityLock, verifyIntegrityLock } from './integrity.js';
import { readRegularFile, writeRegularFile } from './safe-fs.js';
import { readZipTextMembers, MAX_ZIP_UNCOMPRESSED_TOTAL } from './zip.js';
import { applyBaseline, createBaselineDocument, loadBaseline, writeBaseline } from './baseline.js';
import { loadRulePack, MAX_PACK_EVALUATIONS, MAX_PACK_SCAN_CHARACTERS } from './packs.js';
import { buildProvenance } from './provenance.js';

const HELP = `SkillGuard ${VERSION} — security auditing and integrity checks for AI agent skills

USAGE
  skillguard [scan] [path ...] [options]
  skillguard lock [skill-directory] [--output .skillguard.lock.json]
  skillguard verify [skill-directory] [--lock .skillguard.lock.json]
  skillguard baseline create [path ...] [--output .skillguard-baseline.json]
  skillguard mcp

SCAN OPTIONS
  --format <text|json|sarif|markdown>  Output format (default: text)
  --output <file>             Write the report to a file instead of stdout (must not replace an input)
  --fail-on <level>           Exit 1 at/above: critical|high|medium|low|none (default: high)
  --max-files <number>        Maximum files to inspect (default: 5000)
  --max-findings <number>     Maximum findings across the scan (default: 10000; hard max: 20000)
  --max-file-bytes <number>   Skip larger text files (default: 1048576)
  --max-total-bytes <number>  Total bytes read across scan inputs (default: 134217728; hard max: 536870912)
  --max-directories <number>  Maximum directories to visit (default: 10000)
  --max-entries <number>      Maximum directory entries (default: 100000; hard max: 1000000)
  --max-depth <number>        Maximum directory depth (default: 40)
  --allow-skipped             Exit successfully even when some files were skipped
  --baseline <file>           Suppress findings listed in a baseline file
  --pack <file>               Load an offline custom rule pack (repeatable)

LOCK / VERIFY OPTIONS
  --output <file>             Lock output path (lock); report path (verify)
  --lock <file>               Lock file to verify (default: .skillguard.lock.json)

BASELINE OPTIONS
  --output <file>             Baseline output path (default: .skillguard-baseline.json)
  --reason <text>             Reason recorded for accepted findings

GENERAL
  --no-color                  Disable terminal colors
  -h, --help                  Show this help
  -v, --version               Show version

EXAMPLES
  skillguard ./my-skill
  skillguard ./bundle.zip
  skillguard ./skills --baseline .skillguard-baseline.json
  skillguard ./skills --pack ./packs/extra.json
  skillguard baseline create ./my-skill --reason "Reviewed 2026-11-12"
  skillguard mcp

SkillGuard never executes skill scripts or downloads remote content.
`;

function parseArgs(argv) {
  const args = [...argv];
  let command = 'scan';
  if (['scan', 'lock', 'verify', 'baseline', 'mcp'].includes(args[0])) command = args.shift();
  let baselineSub = null;
  if (command === 'baseline') {
    baselineSub = args.shift() ?? 'create';
    if (baselineSub !== 'create') throw new Error('Only "baseline create" is supported.');
  }
  const result = {
    command,
    baselineSub,
    paths: [],
    format: 'text',
    output: null,
    lock: null,
    failOn: 'high',
    maxFiles: 5000,
    maxFindings: DEFAULT_MAX_FINDINGS,
    maxFileBytes: 1024 * 1024,
    maxTotalBytes: MAX_TOTAL_SCAN_BYTES,
    maxDirectories: 10000,
    maxEntries: MAX_DIRECTORY_ENTRIES,
    maxDepth: 40,
    allowSkipped: false,
    color: process.stdout.isTTY === true,
    help: false,
    version: false,
    baseline: null,
    packs: [],
    reason: ''
  };
  for (let index = 0; index < args.length; index += 1) {
    const arg = args[index];
    const next = () => {
      if (!args[index + 1] || args[index + 1].startsWith('--')) throw new Error(`Option ${arg} requires a value.`);
      index += 1;
      return args[index];
    };
    if (arg === '--format') result.format = next();
    else if (arg === '--output') result.output = next();
    else if (arg === '--lock') result.lock = next();
    else if (arg === '--fail-on') result.failOn = next();
    else if (arg === '--max-files') result.maxFiles = Number(next());
    else if (arg === '--max-findings') result.maxFindings = Number(next());
    else if (arg === '--max-file-bytes') result.maxFileBytes = Number(next());
    else if (arg === '--max-total-bytes') result.maxTotalBytes = Number(next());
    else if (arg === '--max-directories') result.maxDirectories = Number(next());
    else if (arg === '--max-entries') result.maxEntries = Number(next());
    else if (arg === '--max-depth') result.maxDepth = Number(next());
    else if (arg === '--allow-skipped') result.allowSkipped = true;
    else if (arg === '--baseline') result.baseline = next();
    else if (arg === '--pack') result.packs.push(next());
    else if (arg === '--reason') result.reason = next();
    else if (arg === '--no-color') result.color = false;
    else if (arg === '--help' || arg === '-h') result.help = true;
    else if (arg === '--version' || arg === '-v') result.version = true;
    else if (arg.startsWith('-')) throw new Error(`Unknown option: ${arg}`);
    else result.paths.push(arg);
  }
  if (!['text', 'json', 'sarif', 'markdown'].includes(result.format)) throw new Error(`Unsupported format: ${result.format}`);
  if (!Object.hasOwn(SEVERITY_ORDER, result.failOn)) throw new Error(`Unsupported --fail-on level: ${result.failOn}`);
  if (!Number.isInteger(result.maxFiles) || result.maxFiles < 1) throw new Error('--max-files must be a positive integer.');
  if (!Number.isSafeInteger(result.maxFindings) || result.maxFindings < 1 || result.maxFindings > MAX_FINDINGS_LIMIT) throw new Error('--max-findings must be a positive safe integer no greater than ' + MAX_FINDINGS_LIMIT + '.');
  if (!Number.isInteger(result.maxFileBytes) || result.maxFileBytes < 1) throw new Error('--max-file-bytes must be a positive integer.');
  if (!Number.isSafeInteger(result.maxTotalBytes) || result.maxTotalBytes < 1 || result.maxTotalBytes > MAX_TOTAL_SCAN_BYTES_LIMIT) throw new Error('--max-total-bytes must be a positive safe integer no greater than ' + MAX_TOTAL_SCAN_BYTES_LIMIT + '.');
  if (!Number.isInteger(result.maxDirectories) || result.maxDirectories < 1) throw new Error('--max-directories must be a positive integer.');
  if (!Number.isSafeInteger(result.maxEntries) || result.maxEntries < 1 || result.maxEntries > MAX_DIRECTORY_ENTRIES_LIMIT) throw new Error(`--max-entries must be a positive safe integer no greater than ${MAX_DIRECTORY_ENTRIES_LIMIT}.`);
  if (!Number.isInteger(result.maxDepth) || result.maxDepth < 0) throw new Error('--max-depth must be a non-negative integer.');
  if (result.command === 'verify' && result.format === 'sarif') throw new Error('SARIF format is available for scan reports only.');
  return result;
}

async function writeOutput(outputPath, rendered, options = {}) {
  if (outputPath) {
    await writeRegularFile(path.resolve(outputPath), `${rendered}\n`, {
      encoding: 'utf8',
      inputPaths: options.inputPaths ?? [],
      rejectWithinDirectories: options.rejectWithinDirectories === true
    });
  } else process.stdout.write(`${rendered}\n`);
}

async function collectScanInputs(paths, options) {
  const files = [];
  const skipped = [];
  const roots = [];
  const budget = createCollectionBudget(options);
  for (const input of paths.length ? paths : ['.']) {
    const absolute = path.resolve(input);
    roots.push(absolute);
    if (budget.bytesExhausted) {
      skipped.push({ file: absolute, reason: 'Total scan byte limit (' + budget.maxTotalBytes + ' bytes) reached; path was not scanned.' });
      continue;
    }
    if (absolute.toLowerCase().endsWith('.zip')) {
      const remainingFiles = budget.maxFiles - budget.filesVisited;
      if (remainingFiles <= 0) {
        skipped.push({ file: absolute, reason: 'File limit (' + budget.maxFiles + ') reached; ZIP archive was not scanned.' });
        continue;
      }
      const remainingTotalBytes = budget.maxTotalBytes - budget.bytesVisited;
      if (remainingTotalBytes <= 0) {
        budget.bytesExhausted = true;
        skipped.push({ file: absolute, reason: 'Total scan byte limit (' + budget.maxTotalBytes + ' bytes) reached; ZIP archive was not scanned.' });
        continue;
      }
      const zip = await readZipTextMembers(absolute, {
        maxUncompressedFile: options.maxFileBytes,
        maxUncompressedTotal: Math.min(MAX_ZIP_UNCOMPRESSED_TOTAL, remainingTotalBytes)
      });
      const candidates = zip.members.slice(0, remainingFiles);
      const acceptedMembers = [];
      let acceptedBytes = 0;
      for (const member of candidates) {
        const memberBytes = Buffer.byteLength(member.content, 'utf8');
        if (memberBytes > remainingTotalBytes - acceptedBytes) {
          budget.bytesExhausted = true;
          skipped.push({
            file: absolute,
            reason: 'Total scan byte limit (' + budget.maxTotalBytes + ' bytes) reached; remaining ZIP members and later inputs were not scanned.'
          });
          break;
        }
        acceptedMembers.push(member);
        acceptedBytes += memberBytes;
      }
      for (const member of acceptedMembers) {
        files.push({ filePath: path.basename(absolute) + '/' + member.filePath, content: member.content });
      }
      budget.filesVisited += acceptedMembers.length;
      budget.bytesVisited += acceptedBytes;
      if (zip.members.length > candidates.length) {
        skipped.push({
          file: absolute,
          reason: 'File limit (' + budget.maxFiles + ') reached; ' + (zip.members.length - candidates.length) + ' ZIP member(s) were not scanned.'
        });
      }
      if (
        remainingTotalBytes <= MAX_ZIP_UNCOMPRESSED_TOTAL &&
        zip.skipped.some((item) => item.reason.includes('ZIP uncompressed total size limit reached.'))
      ) {
        budget.bytesExhausted = true;
      }
      if (budget.bytesVisited >= budget.maxTotalBytes) budget.bytesExhausted = true;
      skipped.push(...zip.skipped.map((item) => ({ file: path.basename(absolute) + '/' + item.file, reason: item.reason })));
      continue;
    }
    const collected = await collectFiles([absolute], { ...options, budget });
    files.push(...collected.files);
    skipped.push(...collected.skipped);
  }
  return { files, skipped, roots };
}
async function loadPacks(packPaths) {
  const packs = [];
  for (const packPath of packPaths) packs.push(await loadRulePack(packPath));
  return packs;
}

async function runScan(options, { writeBaselineFromFindings = false } = {}) {
  const packs = await loadPacks(options.packs);
  const { files, skipped, roots } = await collectScanInputs(options.paths, options);
  const findings = [];
  const analysisReasons = new Set();
  const packBudget = { remainingEvaluations: MAX_PACK_EVALUATIONS, remainingCharacters: MAX_PACK_SCAN_CHARACTERS };
  let analysisTruncated = false;
  let findingsTruncated = false;
  let analyzedFiles = 0;

  for (let index = 0; index < files.length; index += 1) {
    const file = files[index];
    const remaining = options.maxFindings - findings.length;
    if (remaining <= 0) {
      analysisTruncated = true;
      findingsTruncated = true;
      analysisReasons.add('findings');
      skipped.push({ file: file.filePath, reason: 'Finding limit (' + options.maxFindings + ') reached; this and later files were not analyzed.' });
      break;
    }
    const analysis = analyzeFileDetailed({
      filePath: path.relative(process.cwd(), file.filePath),
      content: file.content
    }, { packs, maxFindings: remaining, packBudget });
    findings.push(...analysis.findings);
    analyzedFiles += 1;
    for (const reason of analysis.truncationReasons) analysisReasons.add(reason);
    if (analysis.truncated) {
      analysisTruncated = true;
      if (analysis.truncationReasons.includes('findings')) {
        findingsTruncated = true;
        skipped.push({ file: file.filePath, reason: 'Finding limit (' + options.maxFindings + ') reached; this file may contain additional findings.' });
        const next = files[index + 1];
        if (next) skipped.push({ file: next.filePath, reason: 'Finding limit reached; ' + (files.length - index - 1) + ' remaining file(s) were not analyzed.' });
        break;
      }
      skipped.push({ file: file.filePath, reason: 'Per-file analysis budget reached (' + analysis.truncationReasons.join(', ') + '); this file is incomplete.' });
    }
  }

  const inputPaths = [
    ...files.map((file) => file.filePath),
    ...skipped.map((item) => item.file),
    ...options.packs,
    ...(options.baseline ? [options.baseline] : []),
    ...roots
  ];

  if (writeBaselineFromFindings) {
    if (!files.length || skipped.length || analysisTruncated) {
      const detail = analysisTruncated ? 'an analysis safety budget was reached' : skipped.length ? `${skipped.length} item(s) were skipped` : 'no supported files were scanned';
      process.stderr.write(`SkillGuard: cannot create a baseline from an incomplete scan (${detail}). Resolve all omissions and retry.\n`);
      return 2;
    }
    const doc = createBaselineDocument({ findings, reason: options.reason, version: VERSION });
    const out = path.resolve(options.output ?? '.skillguard-baseline.json');
    await writeBaseline(out, doc, { inputPaths });
    process.stdout.write(`SkillGuard: baseline created with ${doc.accepted.length} accepted finding(s): ${out}\n`);
    return 0;
  }

  let suppressed = [];
  if (options.baseline) {
    const baselineDoc = await loadBaseline(options.baseline);
    const applied = applyBaseline(findings, baselineDoc);
    findings.splice(0, findings.length, ...applied.active);
    suppressed = applied.suppressed;
  }

  const report = createReport({
    findings, filesScanned: analyzedFiles, skipped,
    root: options.paths.length ? options.paths.join(', ') : '.',
    analysisTruncated, findingsTruncated,
    findingsLimit: options.maxFindings,
    truncationReasons: [...analysisReasons]
  });
  if (suppressed.length) {
    report.summary.suppressed = suppressed.length;
    report.suppressed = suppressed;
  }
  report.provenance = await buildProvenance({ roots, files: files.slice(0, analyzedFiles) });
  const rendered = options.format === 'json'
    ? JSON.stringify(report, null, 2)
    : options.format === 'sarif'
      ? JSON.stringify(toSarif(report), null, 2)
      : options.format === 'markdown'
        ? toMarkdown(report)
        : formatText(report, { color: options.color });
  await writeOutput(options.output, rendered, { inputPaths });
  if (!files.length) {
    process.stderr.write('SkillGuard: no supported files could be scanned. Check the path and skipped-file details.\n');
    return 2;
  }
  if (analysisTruncated) {
    process.stderr.write('SkillGuard: analysis incomplete; a safety budget was reached. --allow-skipped cannot override analysis truncation.\n');
    return 2;
  }
  if (skipped.length && !options.allowSkipped) {
    process.stderr.write(`SkillGuard: scan incomplete; ${skipped.length} item(s) were skipped. Resolve them or explicitly pass --allow-skipped.\n`);
    return 2;
  }
  const threshold = SEVERITY_ORDER[options.failOn];
  const shouldFail = options.failOn !== 'none' && findings.some((finding) => SEVERITY_ORDER[finding.severity] >= threshold);
  return shouldFail ? 1 : 0;
}

async function runLock(options) {
  const root = path.resolve(options.paths[0] ?? '.');
  if (!(await fs.stat(root)).isDirectory()) throw new Error('The lock command expects a skill directory.');
  const output = path.resolve(options.output ?? path.join(root, '.skillguard.lock.json'));
  const lock = await createIntegrityLock(root, {
    maxFiles: options.maxFiles,
    maxDirectories: options.maxDirectories,
    maxDepth: options.maxDepth,
    maxEntries: options.maxEntries,
    exclude: [output],
    outputPath: output
  });
  if (!lock.files.length) throw new Error('No files found to include in the integrity lock.');
  await fs.mkdir(path.dirname(output), { recursive: true });
  await writeOutput(output, JSON.stringify(lock, null, 2), {
    inputPaths: lock.files.map((entry) => path.resolve(root, entry.path))
  });
  process.stdout.write(`SkillGuard: integrity lock created for ${lock.files.length} file(s): ${output}\n`);
  return lock.files.length ? 0 : 2;
}

async function runVerify(options) {
  const root = path.resolve(options.paths[0] ?? '.');
  if (!(await fs.stat(root)).isDirectory()) throw new Error('The verify command expects a skill directory.');
  const lockPath = path.resolve(options.lock ?? path.join(root, '.skillguard.lock.json'));
  let lock;
  try {
    const lockRead = await readRegularFile(lockPath, { maxBytes: 16 * 1024 * 1024 });
    if (lockRead.oversized) throw new Error('Lock file exceeds the 16 MiB safety limit.');
    lock = JSON.parse(lockRead.bytes.toString('utf8'));
  } catch (error) {
    process.stderr.write(`SkillGuard: cannot safely read lock file ${lockPath}: ${error.message}\n`);
    return 2;
  }
  let result;
  try {
    result = await verifyIntegrityLock(root, lock, {
      maxFiles: options.maxFiles,
      maxDirectories: options.maxDirectories,
      maxDepth: options.maxDepth,
      maxEntries: options.maxEntries,
      exclude: [lockPath]
    });
  }
  catch (error) { process.stderr.write(`SkillGuard: ${error.message}\n`); return 2; }
  const rendered = options.format === 'json' ? JSON.stringify(result, null, 2) : [
    `SkillGuard integrity verification: ${result.valid ? 'MATCH' : 'DRIFT DETECTED'}`,
    `Expected ${result.summary.expected} file(s) · Current ${result.summary.current} file(s)`,
    `Changed ${result.summary.changed} · Added ${result.summary.added} · Missing ${result.summary.missing}`,
    ...result.changed.map((item) => `  CHANGED ${item.path}`),
    ...result.added.map((item) => `  ADDED   ${item}`),
    ...result.missing.map((item) => `  MISSING ${item}`)
  ].join('\n');
  const inputPaths = [
    lockPath,
    ...lock.files.map((entry) => path.resolve(root, entry.path)),
    ...result.added.map((file) => path.resolve(root, file)),
    root
  ];
  await writeOutput(options.output, rendered, { inputPaths, rejectWithinDirectories: true });
  return result.valid ? 0 : 1;
}

export async function run(argv = process.argv.slice(2)) {
  let options;
  try { options = parseArgs(argv); }
  catch (error) { process.stderr.write(`SkillGuard: ${error.message}\nRun with --help for usage.\n`); return 2; }
  if (options.help) { process.stdout.write(HELP); return 0; }
  if (options.version) { process.stdout.write(`${VERSION}\n`); return 0; }
  try {
    if (options.command === 'mcp') {
      await import('./mcp-server.js');
      return 0;
    }
    if (options.command === 'lock') return await runLock(options);
    if (options.command === 'verify') return await runVerify(options);
    if (options.command === 'baseline') return await runScan(options, { writeBaselineFromFindings: true });
    return await runScan(options);
  } catch (error) {
    process.stderr.write(`SkillGuard: unexpected error: ${error.message}\n`);
    return 2;
  }
}

function isCliEntryPoint() {
  if (typeof import.meta.main === 'boolean') return import.meta.main;
  // Older Node versions resolve the module behind an npm link but leave
  // the link itself in argv. Compare the two paths after resolution.
  const entry = process.argv[1];
  if (!entry) return false;
  const here = fileURLToPath(import.meta.url);
  if (path.resolve(entry) === here) return true;
  try {
    return realpathSync(entry) === here;
  } catch {
    // An importing host can supply a virtual or missing argv[1].
    return false;
  }
}

if (isCliEntryPoint()) {
  run().then((code) => { process.exitCode = code; }).catch((error) => {
    process.stderr.write(`SkillGuard: unexpected error: ${error.message}\n`);
    process.exitCode = 2;
  });
}
