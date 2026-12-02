/**
 * Lightweight, dependency-free data-flow heuristics for JS/TS and Python.
 * Not a full AST. Tracks simple identifier assignments from secret/env sources
 * to network or execution sinks within the same file.
 */

import { DEFAULT_MAX_FINDINGS, MAX_FINDINGS_LIMIT, MAX_ANALYSIS_LINES_PER_FILE, MAX_ANALYSIS_BYTES_PER_FILE, limitAnalysisText } from './scanner.js';

const JS_SOURCE = /\b(?:process\.env(?:\.[A-Za-z0-9_]+|\[[^\]]+\])|Deno\.env\.get\s*\(|os\.environ(?:\[[^\]]+\]|\.get\s*\()|os\.getenv\s*\()/;
const JS_ASSIGN = /(?:const|let|var)\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*([^;\n]+)/g;
const PY_ASSIGN = /^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.+)$/gm;
const SINK_PATTERNS = [
  /\bfetch\s*\(/,
  /\baxios\.(?:get|post|put|delete|request)\s*\(/,
  /\b(?:http|https)\.request\s*\(/,
  /\brequests?\.(?:get|post|put|delete|request)\s*\(/,
  /\burllib\.request\.urlopen\s*\(/,
  /\b(?:child_process\.)?(?:exec|execSync|spawn|spawnSync)\s*\(/,
  /\bsubprocess\.(?:run|call|Popen|check_output)\s*\(/,
  /\beval\s*\(/,
  /\bFunction\s*\(/,
  /\bcurl\b/,
  /\bwget\b/
];
const IDENTIFIER = /[A-Za-z_][A-Za-z0-9_]*/g;
const SENSITIVE_NAMES = new Set(['secret', 'token', 'password', 'credential', 'apikey', 'api_key', 'api-key']);

function isSensitiveName(name) {
  return SENSITIVE_NAMES.has(name.toLowerCase());
}
export const MAX_TAINTED_IDENTIFIERS = 256;
const MAX_IDENTIFIERS_PER_LINE = 10000;

function isJsOrTs(filePath) {
  return /\.(?:js|mjs|cjs|ts|tsx|jsx)$/i.test(filePath);
}

function isPython(filePath) {
  return /\.py$/i.test(filePath);
}

function collectTaintedNames(text, language) {
  const tainted = new Set();
  const assignment = language === 'js' ? new RegExp(JS_ASSIGN.source, 'g') : new RegExp(PY_ASSIGN.source, 'gm');
  let truncated = false;
  let match;
  while ((match = assignment.exec(text)) !== null) {
    const [, name, expression] = match;
    if (JS_SOURCE.test(expression) || /(?:secret|token|password|api[_-]?key|credential)/i.test(expression)) {
      if (!tainted.has(name)) {
        if (tainted.size >= MAX_TAINTED_IDENTIFIERS) {
          truncated = true;
          break;
        }
        tainted.add(name);
      }
    }
    if (match[0].length === 0) assignment.lastIndex += 1;
  }
  return { tainted, truncated };
}

/**
 * @returns {Array<{ line: number, message: string, snippet: string }>}
 */
export function analyzeDataFlow({ filePath, content }, options = {}) {
  const findings = [];
  const reasons = new Set();
  Object.defineProperties(findings, {
    truncated: { value: false, writable: true },
    limitReason: { value: null, writable: true },
    truncationReasons: { value: reasons }
  });
  const mark = (reason) => {
    findings.truncated = true;
    reasons.add(reason);
    findings.limitReason ??= reason;
  };
  if (!filePath || !content) return findings;
  const language = isJsOrTs(filePath) ? 'js' : isPython(filePath) ? 'py' : null;
  if (!language) return findings;

  const maxFindings = options.maxFindings ?? DEFAULT_MAX_FINDINGS;
  if (!Number.isSafeInteger(maxFindings) || maxFindings < 1 || maxFindings > MAX_FINDINGS_LIMIT) {
    throw new RangeError('maxFindings must be a positive safe integer no greater than ' + MAX_FINDINGS_LIMIT + '.');
  }
  const limited = limitAnalysisText(String(content), options.maxLines ?? MAX_ANALYSIS_LINES_PER_FILE, options.maxBytes ?? MAX_ANALYSIS_BYTES_PER_FILE);
  if (limited.truncated) mark(limited.reason ?? 'lines');
  const lines = limited.content.split(/\r?\n/u);
  const collected = collectTaintedNames(limited.content, language);
  const tainted = collected.tainted;
  if (collected.truncated) {
    mark('tainted-identifier-limit');
    return findings;
  }

  for (let index = 0; index < lines.length; index += 1) {
    const line = lines[index];
    if (!SINK_PATTERNS.some((re) => re.test(line))) continue;
    const identifiers = [];
    IDENTIFIER.lastIndex = 0;
    let match;
    while ((match = IDENTIFIER.exec(line)) !== null) {
      identifiers.push(match[0]);
      if (identifiers.length > MAX_IDENTIFIERS_PER_LINE) {
        mark('dataflow-token-limit');
        break;
      }
    }
    if (reasons.has('dataflow-token-limit')) break;

    let finding = null;
    if (JS_SOURCE.test(line) || identifiers.some(isSensitiveName)) {
      finding = {
        line: index + 1,
        message: 'Possible data-flow: secret/environment source reaches a network or execution sink on the same line.',
        snippet: line.slice(0, 180)
      };
    } else {
      const matchedName = identifiers.find((name) => tainted.has(name));
      if (matchedName) {
        finding = {
          line: index + 1,
          message: 'Possible data-flow: identifier "' + matchedName + '" (assigned from env/secret-like source) reaches a network or execution sink.',
          snippet: line.slice(0, 180)
        };
      }
    }
    if (!finding) continue;
    findings.push(finding);
    if (findings.length >= maxFindings) {
      mark('findings');
      break;
    }
  }
  return findings;
}

export function supportsDataFlow(filePath) {
  return isJsOrTs(filePath) || isPython(filePath);
}
