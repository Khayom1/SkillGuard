#!/usr/bin/env node
/**
 * Minimal offline MCP server (JSON-RPC over stdio) for SkillGuard.
 * Tools: skillguard_scan, skillguard_verify, skillguard_lock
 * No network, no execution of scanned content.
 */
import fs from 'node:fs/promises';
import path from 'node:path';
import { VERSION } from './version.js';
import { analyzeFileDetailed, createReport, DEFAULT_MAX_FINDINGS, MAX_FINDINGS_LIMIT } from './analyze.js';
import { SEVERITY_ORDER } from './rules.js';
import { collectFiles } from './files.js';
import { MAX_PACK_EVALUATIONS, MAX_PACK_SCAN_CHARACTERS } from './packs.js';
import { createIntegrityLock, verifyIntegrityLock } from './integrity.js';
import { readRegularFile, writeRegularFile } from './safe-fs.js';

const MAX_MCP_MESSAGE_BYTES = 16 * 1024 * 1024;
const MAX_MCP_HEADER_BYTES = 8 * 1024;
const MAX_MCP_BUFFER_BYTES = 32 * 1024 * 1024;
const MAX_PENDING_MCP_MESSAGES = 64;
const MAX_PENDING_MCP_BYTES = 32 * 1024 * 1024;


function isWithinDirectory(root, target) {
  const relative = path.relative(root, target);
  return relative === '' || (relative !== '..' && !relative.startsWith('..' + path.sep) && !path.isAbsolute(relative));
}

async function resolveWorkspacePath(value, label = 'path') {
  if (typeof value !== 'string' || !value.trim()) {
    throw new Error(label + ' must be a non-empty path string.');
  }
  const absolute = path.resolve(value);
  const workspace = await fs.realpath(process.cwd());
  const [canonical, stat] = await Promise.all([
    fs.realpath(absolute),
    fs.lstat(absolute)
  ]);
  if (stat.isSymbolicLink()) throw new Error(label + ' must not be a symbolic link.');
  if (!stat.isFile() && !stat.isDirectory()) throw new Error(label + ' must be a regular file or directory.');
  if (!isWithinDirectory(workspace, canonical)) {
    throw new Error(label + ' must resolve inside the MCP server working directory.');
  }
  return { canonical, stat };
}

async function resolvePathWithin(root, value, label) {
  if (typeof value !== 'string' || !value.trim()) {
    throw new Error(label + ' must be a non-empty path string.');
  }
  const absolute = path.resolve(root, value);
  const parent = await fs.realpath(path.dirname(absolute));
  if (!isWithinDirectory(root, parent)) {
    throw new Error(label + ' must be inside the selected skill directory.');
  }
  let stat = null;
  try {
    stat = await fs.lstat(absolute);
  } catch (error) {
    if (error.code !== 'ENOENT') throw error;
  }
  if (stat?.isSymbolicLink()) throw new Error(label + ' must not be a symbolic link.');
  if (stat && !stat.isFile()) throw new Error(label + ' must be a regular file.');
  return absolute;
}

async function send(message) {
  let body = JSON.stringify(message);
  if (Buffer.byteLength(body, 'utf8') > MAX_MCP_MESSAGE_BYTES) {
    const id = message && typeof message === 'object' && Object.hasOwn(message, 'id')
      ? message.id
      : null;
    body = JSON.stringify({
      jsonrpc: '2.0',
      id,
      result: {
        content: [{
          type: 'text',
          text: 'MCP response exceeds the 16 MiB safety limit; narrow the scan target or use CLI report output.'
        }],
        isError: true
      }
    });
  }

  // Wait for each write callback before producing another response. This keeps
  // stdout backpressure from accumulating an unbounded queue of MCP frames.
  await new Promise((resolve, reject) => {
    process.stdout.write(body + '\n', (error) => {
      if (error) reject(error);
      else resolve();
    });
  });
}

function toolList() {
  return {
    tools: [
      {
        name: 'skillguard_scan',
        description: 'Offline static security scan of a path inside the MCP server working directory. Never executes content.',
        inputSchema: {
          type: 'object',
          properties: {
            path: { type: 'string', description: 'Skill directory or file path inside the MCP server working directory' },
            failOn: { type: 'string', enum: ['critical', 'high', 'medium', 'low', 'none'], default: 'high' },
            maxFindings: { type: 'integer', minimum: 1, maximum: MAX_FINDINGS_LIMIT, default: DEFAULT_MAX_FINDINGS, description: 'Maximum findings across this scan' }
          },
          required: ['path']
        }
      },
      {
        name: 'skillguard_verify',
        description: 'Verify a SkillGuard integrity lock against a skill directory.',
        inputSchema: {
          type: 'object',
          properties: {
            path: { type: 'string' },
            lock: { type: 'string', description: 'Optional lock file path relative to the selected skill directory' }
          },
          required: ['path']
        }
      },
      {
        name: 'skillguard_lock',
        description: 'Create a SHA-256 integrity lock for a skill directory.',
        inputSchema: {
          type: 'object',
          properties: {
            path: { type: 'string' },
            output: { type: 'string', description: 'Optional output path relative to the selected skill directory; its parent directory must already exist' }
          },
          required: ['path']
        }
      }
    ]
  };
}

async function callTool(name, args = {}) {
  if (!args || typeof args !== 'object' || Array.isArray(args)) {
    throw new Error('Tool arguments must be an object.');
  }

  if (name === 'skillguard_scan') {
    const { canonical: target } = await resolveWorkspacePath(args.path, 'path');
    const failOn = args.failOn ?? 'high';
    if (!Object.hasOwn(SEVERITY_ORDER, failOn)) throw new Error('failOn must be critical, high, medium, low, or none.');
    const maxFindings = args.maxFindings ?? DEFAULT_MAX_FINDINGS;
    if (!Number.isSafeInteger(maxFindings) || maxFindings < 1 || maxFindings > MAX_FINDINGS_LIMIT) throw new Error('maxFindings must be a positive safe integer no greater than ' + MAX_FINDINGS_LIMIT + '.');
    const { files, skipped: collectedSkipped } = await collectFiles([target], {});
    const skipped = [...collectedSkipped];
    const findings = [];
    const reasons = new Set();
    const packBudget = { remainingEvaluations: MAX_PACK_EVALUATIONS, remainingCharacters: MAX_PACK_SCAN_CHARACTERS };
    let analysisTruncated = false;
    let findingsTruncated = false;
    let analyzedFiles = 0;

    for (let index = 0; index < files.length; index += 1) {
      const file = files[index];
      const remaining = maxFindings - findings.length;
      if (remaining <= 0) {
        analysisTruncated = true;
        findingsTruncated = true;
        reasons.add('findings');
        skipped.push({ file: file.filePath, reason: 'Finding limit (' + maxFindings + ') reached; remaining files were not analyzed.' });
        break;
      }
      const analysis = analyzeFileDetailed({ filePath: path.relative(process.cwd(), file.filePath), content: file.content }, { maxFindings: remaining, packBudget });
      findings.push(...analysis.findings);
      analyzedFiles += 1;
      for (const reason of analysis.truncationReasons) reasons.add(reason);
      if (analysis.truncated) {
        analysisTruncated = true;
        if (analysis.truncationReasons.includes('findings')) {
          findingsTruncated = true;
          skipped.push({ file: file.filePath, reason: 'Finding limit reached; this file may contain additional findings.' });
          const next = files[index + 1];
          if (next) skipped.push({ file: next.filePath, reason: 'Finding limit reached; ' + (files.length - index - 1) + ' remaining file(s) were not analyzed.' });
          break;
        }
        skipped.push({ file: file.filePath, reason: 'Per-file analysis budget reached (' + analysis.truncationReasons.join(', ') + '); this file is incomplete.' });
      }
    }

    const report = createReport({
      findings, filesScanned: analyzedFiles, skipped, root: target,
      analysisTruncated, findingsTruncated, findingsLimit: maxFindings,
      truncationReasons: [...reasons]
    });
    report.summary.failOn = failOn;
    report.summary.thresholdExceeded = failOn !== 'none' && report.findings.some((finding) => SEVERITY_ORDER[finding.severity] >= SEVERITY_ORDER[failOn]);
    return {
      content: [{ type: 'text', text: JSON.stringify(report, null, 2) }],
      ...(report.summary.complete ? {} : { isError: true })
    };
  }
  if (name === 'skillguard_lock') {
    const resolved = await resolveWorkspacePath(args.path, 'path');
    if (!resolved.stat.isDirectory()) throw new Error('The lock tool expects a skill directory.');
    const output = await resolvePathWithin(resolved.canonical, args.output ?? '.skillguard.lock.json', 'output');
    const lock = await createIntegrityLock(resolved.canonical, { exclude: [output], outputPath: output });
    await writeRegularFile(output, JSON.stringify(lock, null, 2) + '\n', {
      encoding: 'utf8',
      inputPaths: lock.files.map((entry) => path.resolve(resolved.canonical, entry.path))
    });
    return { content: [{ type: 'text', text: JSON.stringify({ output, files: lock.files.length }, null, 2) }] };
  }
  if (name === 'skillguard_verify') {
    const resolved = await resolveWorkspacePath(args.path, 'path');
    if (!resolved.stat.isDirectory()) throw new Error('The verify tool expects a skill directory.');
    const lockPath = await resolvePathWithin(resolved.canonical, args.lock ?? '.skillguard.lock.json', 'lock');
    const lockRead = await readRegularFile(lockPath, { maxBytes: 16 * 1024 * 1024, allowedRoot: resolved.canonical });
    if (lockRead.oversized) throw new Error('Lock file exceeds the 16 MiB safety limit.');
    const lock = JSON.parse(lockRead.bytes.toString('utf8'));
    const result = await verifyIntegrityLock(resolved.canonical, lock, { exclude: [lockPath] });
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  }
  throw new Error('Unknown tool: ' + name);
}
async function handleMessage(message) {
  const isObject = Boolean(message && typeof message === 'object' && !Array.isArray(message));
  const hasId = isObject && Object.hasOwn(message, 'id');
  const id = hasId ? message.id : null;
  const validId = !hasId || typeof id === 'string' || typeof id === 'number' || id === null;
  const hasParams = isObject && Object.hasOwn(message, 'params');
  const validParams = !hasParams || (message.params !== null && typeof message.params === 'object');
  const responseId = validId ? id : null;
  if (
    !isObject ||
    message.jsonrpc !== '2.0' ||
    typeof message.method !== 'string' ||
    !validId ||
    !validParams
  ) {
    await send({ jsonrpc: '2.0', id: responseId, error: { code: -32600, message: 'Invalid Request' } });
    return;
  }

  const { method, params } = message;
  if (method === 'initialize') {
    if (!hasId) return;
    await send({
      jsonrpc: '2.0',
      id,
      result: {
        protocolVersion: '2024-11-05',
        capabilities: { tools: {} },
        serverInfo: { name: 'skillguard', version: VERSION }
      }
    });
    return;
  }
  if (method === 'notifications/initialized' || method === 'initialized') return;
  if (method === 'tools/list') {
    if (hasId) await send({ jsonrpc: '2.0', id, result: toolList() });
    return;
  }
  if (method === 'tools/call') {
    if (!hasId) return;
    if (!params || typeof params !== 'object' || Array.isArray(params) || typeof params.name !== 'string') {
      await send({ jsonrpc: '2.0', id, error: { code: -32602, message: 'Invalid params' } });
      return;
    }
    const args = params.arguments;
    if (args !== undefined && (!args || typeof args !== 'object' || Array.isArray(args))) {
      await send({ jsonrpc: '2.0', id, error: { code: -32602, message: 'Invalid params' } });
      return;
    }
    try {
      const result = await callTool(params.name, params.arguments ?? {});
      await send({ jsonrpc: '2.0', id, result });
    } catch (error) {
      await send({
        jsonrpc: '2.0',
        id,
        result: {
          content: [{ type: 'text', text: (error instanceof Error ? error.message : String(error)).slice(0, 4096) }],
          isError: true
        }
      });
    }
    return;
  }
  if (method === 'ping') {
    if (hasId) await send({ jsonrpc: '2.0', id, result: {} });
    return;
  }
  if (hasId) {
    await send({ jsonrpc: '2.0', id, error: { code: -32601, message: 'Method not found: ' + method } });
  }
}
async function main() {
  let buffer = Buffer.alloc(0);
  let messageQueue = Promise.resolve();
  let pendingBytes = 0;
  let pendingMessages = 0;
  let stopped = false;

  const stopInput = (reason) => {
    if (stopped) return;
    stopped = true;
    buffer = Buffer.alloc(0);
    process.stderr.write('SkillGuard MCP: ' + reason + '\n');
    process.stdin.pause();
  };

  const enqueueBody = (body) => {
    const byteLength = Buffer.byteLength(body, 'utf8');
    if (
      pendingMessages >= MAX_PENDING_MCP_MESSAGES ||
      pendingBytes + byteLength > MAX_PENDING_MCP_BYTES
    ) {
      stopInput('Too many pending MCP messages; input was paused.');
      return;
    }
    pendingMessages += 1;
    pendingBytes += byteLength;
    messageQueue = messageQueue.then(async () => {
      try {
        let message;
        try {
          message = JSON.parse(body);
        } catch {
          await send({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } });
          return;
        }
        await handleMessage(message);
      } catch (error) {
        process.stderr.write('SkillGuard MCP: ' + error.message + '\n');
      } finally {
        pendingMessages -= 1;
        pendingBytes -= byteLength;
      }
    });
  };

  const parseBufferedInput = () => {
    while (!stopped) {
      const headerEnd = buffer.indexOf('\r\n\r\n');
      if (headerEnd !== -1) {
        if (headerEnd > MAX_MCP_HEADER_BYTES) {
          stopInput('MCP header exceeds 8 KiB.');
          return;
        }
        const header = buffer.subarray(0, headerEnd).toString('utf8');
        const contentLengthHeaders = header.split('\r\n')
          .filter((line) => /^content-length\s*:/i.test(line));
        if (contentLengthHeaders.length !== 1) {
          stopInput('Each framed MCP message must contain exactly one Content-Length header.');
          return;
        }
        const match = /^content-length\s*:\s*(\d+)\s*$/i.exec(contentLengthHeaders[0]);
        if (!match) {
          stopInput('MCP Content-Length header is invalid.');
          return;
        }
        const length = Number(match[1]);
        if (!Number.isSafeInteger(length) || length < 0 || length > MAX_MCP_MESSAGE_BYTES) {
          stopInput('MCP message length is invalid or exceeds ' + MAX_MCP_MESSAGE_BYTES + ' bytes.');
          return;
        }
        const bodyStart = headerEnd + 4;
        if (buffer.length < bodyStart + length) return;
        const body = buffer.subarray(bodyStart, bodyStart + length).toString('utf8');
        buffer = buffer.subarray(bodyStart + length);
        enqueueBody(body);
        continue;
      }

      const prefix = buffer.subarray(0, Math.min(buffer.length, 64)).toString('ascii').trimStart().toLowerCase();
      const firstLine = prefix.split(/\r?\n/, 1)[0] ?? '';
      if (/^[a-z][a-z0-9-]*\s*:/.test(firstLine)) {
        if (buffer.length > MAX_MCP_HEADER_BYTES) stopInput('MCP header exceeds 8 KiB.');
        return;
      }

      const newline = buffer.indexOf('\n');
      if (newline !== -1) {
        if (newline > MAX_MCP_MESSAGE_BYTES) {
          stopInput('MCP message exceeds ' + MAX_MCP_MESSAGE_BYTES + ' bytes.');
          return;
        }
        const line = buffer.subarray(0, newline).toString('utf8').trim();
        buffer = buffer.subarray(newline + 1);
        if (line) enqueueBody(line);
        continue;
      }
      if (buffer.length > MAX_MCP_MESSAGE_BYTES) {
        stopInput('MCP message exceeds ' + MAX_MCP_MESSAGE_BYTES + ' bytes.');
        return;
      }
      return;
    }
  };

  process.stdin.on('data', (chunk) => {
    if (stopped) return;
    if (buffer.length + chunk.length > MAX_MCP_BUFFER_BYTES) {
      stopInput('Buffered MCP input exceeds 32 MiB.');
      return;
    }
    buffer = Buffer.concat([buffer, chunk]);
    parseBufferedInput();
  });
}

main();
