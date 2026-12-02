import path from 'node:path';
import { readRegularFile } from './safe-fs.js';
import { RULES } from './rules.js';
import { sanitizeAndRedactText, sanitizeAndRedactSnippet } from './sanitize.js';
import { DEFAULT_MAX_FINDINGS, MAX_FINDINGS_LIMIT, MAX_ANALYSIS_LINES_PER_FILE, MAX_ANALYSIS_BYTES_PER_FILE, limitAnalysisText } from './scanner.js';

const MAX_PACK_BYTES = 2 * 1024 * 1024;
const MAX_PACKS = 10;
const MAX_RULES_PER_PACK = 50;
const MAX_TOTAL_RULES = 100;
const MAX_PATTERN_LENGTH = 512;
const MAX_TOTAL_PATTERN_LENGTH = 16 * 1024;
const MAX_RULE_NAME_LENGTH = 160;
const MAX_PACK_NAME_LENGTH = 120;
const MAX_MESSAGE_LENGTH = 1000;
export const MAX_PACK_EVALUATIONS = 100_000;
export const MAX_PACK_SCAN_CHARACTERS = 64 * 1024 * 1024;
const RULE_ID_PATTERN = /^[A-Za-z0-9._-]{2,64}$/u;
const SEVERITIES = new Set(['critical', 'high', 'medium', 'low']);
const BUILTIN_IDS = new Set(RULES.map((rule) => rule.id));

function packError(message) {
  return new Error(sanitizeAndRedactText(message).slice(0, 1000));
}

/**
 * Reject regex constructs that can cause catastrophic backtracking.
 * Custom packs support literals, character classes, anchors, alternation,
 * ordinary groups and non-capturing groups, but not lookarounds or backrefs.
 */
function hasUnsafeRegexComplexity(source) {
  const groups = [];
  let inClass = false;
  let unboundedQuantifiers = 0;
  for (let index = 0; index < source.length; index += 1) {
    const character = source[index];
    if (character === '\\') {
      const next = source[index + 1] ?? '';
      if (/[1-9]/u.test(next)) return true;
      index += 1;
      continue;
    }
    if (inClass) {
      if (character === ']') inClass = false;
      continue;
    }
    if (character === '[') {
      inClass = true;
      continue;
    }
    if (character === '(') {
      if (source[index + 1] === '?') {
        if (source.slice(index, index + 3) !== '(?:') return true;
        index += 2;
      }
      groups.push({ quantified: false, alternation: false });
      continue;
    }
    if (character === ')') {
      const group = groups.pop();
      if (!group) continue;
      const quantifier = /^(?:[*+?]|\{\d+(?:,\d*)?\})/u.exec(source.slice(index + 1));
      if (quantifier && (group.quantified || group.alternation)) return true;
      if (quantifier && (quantifier[0] === '*' || quantifier[0] === '+' || (quantifier[0].startsWith('{') && quantifier[0].endsWith(',}')))) {
        unboundedQuantifiers += 1;
        if (unboundedQuantifiers > 1) return true;
      }
      if (groups.length) {
        const parent = groups[groups.length - 1];
        parent.quantified ||= group.quantified || Boolean(quantifier);
        parent.alternation ||= group.alternation;
      }
      if (quantifier) index += quantifier[0].length;
      continue;
    }
    if (groups.length && character === '|') {
      groups[groups.length - 1].alternation = true;
    } else if (character === '*' || character === '+' || character === '?' || character === '{') {
      const end = character === '{' ? source.indexOf('}', index + 1) : -1;
      const token = end >= 0 ? source.slice(index, end + 1) : '';
      if (character === '*' || character === '+' || (character === '{' && token.endsWith(',}'))) {
        unboundedQuantifiers += 1;
        if (unboundedQuantifiers > 1) return true;
      }
      if (groups.length) groups[groups.length - 1].quantified = true;
      if (end >= 0) index = end;
    }
  }
  return false;
}

function validateRuleDefinition(rule, seenIds, patternBudget) {
  if (!rule || typeof rule !== 'object' || Array.isArray(rule)) {
    throw packError('Each pack rule must be an object.');
  }
  if (typeof rule.id !== 'string' || !RULE_ID_PATTERN.test(rule.id)) {
    throw packError('Each pack rule id must use 2–64 ASCII letters, digits, dots, underscores, or hyphens.');
  }
  if (BUILTIN_IDS.has(rule.id) || seenIds.has(rule.id)) {
    throw packError('Duplicate or reserved rule id: ' + rule.id);
  }
  seenIds.add(rule.id);
  if (!SEVERITIES.has(rule.severity)) throw packError('Invalid severity for pack rule ' + rule.id);
  if (typeof rule.message !== 'string' || !rule.message.trim() || rule.message.length > MAX_MESSAGE_LENGTH) {
    throw packError('Pack rule message must contain 1–1000 characters.');
  }
  if (rule.name !== undefined && (typeof rule.name !== 'string' || !rule.name.trim() || rule.name.length > MAX_RULE_NAME_LENGTH)) {
    throw packError('Pack rule name must contain 1–160 characters.');
  }
  if (typeof rule.pattern !== 'string' || !rule.pattern || rule.pattern.length > MAX_PATTERN_LENGTH) {
    throw packError('Pack rule pattern must contain 1–512 characters.');
  }
  patternBudget.length += rule.pattern.length;
  if (patternBudget.length > MAX_TOTAL_PATTERN_LENGTH) {
    throw packError('Combined rule pattern length exceeds ' + MAX_TOTAL_PATTERN_LENGTH + ' characters.');
  }
  const flags = rule.flags === undefined ? 'i' : rule.flags;
  if (typeof flags !== 'string' || !/^[imsu]*$/u.test(flags) || new Set(flags).size !== flags.length) {
    throw packError('Rule flags may contain unique i, m, s, and u flags only; stateful g/y flags are not supported.');
  }
  if (hasUnsafeRegexComplexity(rule.pattern)) {
    throw packError('Rule pattern uses lookaround, backreferences, nested quantifiers, quantified alternation, or multiple unbounded quantifiers that may cause excessive backtracking.');
  }
  let regex;
  try {
    regex = new RegExp(rule.pattern, flags);
  } catch {
    throw packError('Invalid regular expression for pack rule ' + rule.id + '.');
  }
  return {
    id: rule.id,
    severity: rule.severity,
    message: sanitizeAndRedactText(rule.message).slice(0, MAX_MESSAGE_LENGTH),
    name: sanitizeAndRedactText(rule.name ?? rule.id).slice(0, MAX_RULE_NAME_LENGTH),
    regex
  };
}

/**
 * Load a bounded, offline JSON rule pack. Regexes are compiled but scanned
 * content is only tested as text; no skill or script is executed.
 */
export async function loadRulePack(filePath) {
  const absolute = path.resolve(filePath);
  const result = await readRegularFile(absolute, { maxBytes: MAX_PACK_BYTES });
  if (result.oversized) throw packError('Rule pack exceeds size limit.');
  let doc;
  try {
    doc = JSON.parse(result.bytes.toString('utf8'));
  } catch {
    throw packError('Rule pack must contain valid JSON.');
  }
  if (!doc || typeof doc !== 'object' || Array.isArray(doc) || doc.schemaVersion !== 1 || !Array.isArray(doc.rules)) {
    throw packError('Rule pack must have schemaVersion=1 and rules[].');
  }
  if (doc.rules.length < 1 || doc.rules.length > MAX_RULES_PER_PACK) {
    throw packError('Rule pack must contain 1–' + MAX_RULES_PER_PACK + ' rules.');
  }
  if (doc.name !== undefined && (typeof doc.name !== 'string' || !doc.name.trim() || doc.name.length > MAX_PACK_NAME_LENGTH)) {
    throw packError('Rule pack name must contain 1–' + MAX_PACK_NAME_LENGTH + ' characters.');
  }
  const seenIds = new Set();
  const patternBudget = { length: 0 };
  const compiled = doc.rules.map((rule) => validateRuleDefinition(rule, seenIds, patternBudget));
  const name = sanitizeAndRedactText(doc.name ?? path.basename(absolute)).slice(0, MAX_PACK_NAME_LENGTH);
  return { name: name || 'custom pack', rules: compiled, path: absolute };
}

function validateCompiledPacks(packs) {
  if (!Array.isArray(packs)) throw packError('Rule packs must be supplied as an array.');
  if (packs.length > MAX_PACKS) throw packError('At most ' + MAX_PACKS + ' rule packs may be loaded at once.');
  const seenIds = new Set(BUILTIN_IDS);
  const patternBudget = { length: 0 };
  let ruleCount = 0;
  for (const pack of packs) {
    if (!pack || typeof pack !== 'object' || Array.isArray(pack) || !Array.isArray(pack.rules)) {
      throw packError('Each loaded rule pack must contain a rules array.');
    }
    if (typeof pack.name !== 'string' || pack.name.length > MAX_PACK_NAME_LENGTH) {
      throw packError('Loaded rule pack name is invalid or too long.');
    }
    if (pack.rules.length > MAX_RULES_PER_PACK) throw packError('Loaded rule pack exceeds the rule count limit.');
    for (const rule of pack.rules) {
      ruleCount += 1;
      if (ruleCount > MAX_TOTAL_RULES) throw packError('Combined rule pack count exceeds ' + MAX_TOTAL_RULES + ' rules.');
      if (!rule || typeof rule !== 'object' || Array.isArray(rule) || typeof rule.id !== 'string' || !RULE_ID_PATTERN.test(rule.id)) {
        throw packError('Loaded pack contains an invalid rule id.');
      }
      if (seenIds.has(rule.id)) throw packError('Duplicate or reserved rule id: ' + rule.id);
      seenIds.add(rule.id);
      if (!SEVERITIES.has(rule.severity) || typeof rule.message !== 'string' || rule.message.length > MAX_MESSAGE_LENGTH) {
        throw packError('Loaded pack rule metadata is invalid for ' + rule.id);
      }
      if (typeof rule.name !== 'string' || rule.name.length > MAX_RULE_NAME_LENGTH || !(rule.regex instanceof RegExp)) {
        throw packError('Loaded pack rule definition is invalid for ' + rule.id);
      }
      if (!/^[imsu]*$/u.test(rule.regex.flags) || new Set(rule.regex.flags).size !== rule.regex.flags.length || rule.regex.source.length > MAX_PATTERN_LENGTH || hasUnsafeRegexComplexity(rule.regex.source)) {
        throw packError('Loaded pack regex is stateful, too large, or potentially expensive for ' + rule.id);
      }
      patternBudget.length += rule.regex.source.length;
      if (patternBudget.length > MAX_TOTAL_PATTERN_LENGTH) throw packError('Combined rule pattern length exceeds ' + MAX_TOTAL_PATTERN_LENGTH + ' characters.');
    }
  }
}

export function applyRulePacksDetailed(text, file, packs, options = {}) {
  if (!packs?.length) return { findings: [], truncated: false, truncationReasons: [] };
  validateCompiledPacks(packs);
  const maxFindings = options.maxFindings ?? DEFAULT_MAX_FINDINGS;
  const requestedEvaluations = options.maxEvaluations ?? MAX_PACK_EVALUATIONS;
  const requestedCharacters = options.maxCharacters ?? MAX_PACK_SCAN_CHARACTERS;
  if (!Number.isSafeInteger(maxFindings) || maxFindings < 1 || maxFindings > MAX_FINDINGS_LIMIT) throw new RangeError('maxFindings must be a positive safe integer no greater than ' + MAX_FINDINGS_LIMIT + '.');
  if (!Number.isSafeInteger(requestedEvaluations) || requestedEvaluations < 1 || requestedEvaluations > MAX_PACK_EVALUATIONS) throw new RangeError('maxEvaluations must be a positive safe integer no greater than ' + MAX_PACK_EVALUATIONS + '.');
  if (!Number.isSafeInteger(requestedCharacters) || requestedCharacters < 1 || requestedCharacters > MAX_PACK_SCAN_CHARACTERS) throw new RangeError('maxCharacters must be a positive safe integer no greater than ' + MAX_PACK_SCAN_CHARACTERS + '.');
  const budget = options.packBudget;
  if (budget !== undefined && (!budget || !Number.isSafeInteger(budget.remainingEvaluations) || budget.remainingEvaluations < 0 || budget.remainingEvaluations > MAX_PACK_EVALUATIONS || !Number.isSafeInteger(budget.remainingCharacters) || budget.remainingCharacters < 0 || budget.remainingCharacters > MAX_PACK_SCAN_CHARACTERS)) {
    throw new TypeError('packBudget must contain bounded non-negative remainingEvaluations and remainingCharacters.');
  }
  const maxEvaluations = Math.min(requestedEvaluations, budget?.remainingEvaluations ?? MAX_PACK_EVALUATIONS);
  const maxCharacters = Math.min(requestedCharacters, budget?.remainingCharacters ?? MAX_PACK_SCAN_CHARACTERS);
  const limited = limitAnalysisText(String(text), options.maxLines ?? MAX_ANALYSIS_LINES_PER_FILE, options.maxBytes ?? MAX_ANALYSIS_BYTES_PER_FILE);
  const lines = limited.content.split(/\r?\n/u);
  const findings = [];
  const reasons = new Set();
  if (limited.truncated) reasons.add(limited.reason ?? 'lines');
  let evaluations = 0;
  let scannedCharacters = 0;
  let stopped = false;

  for (const pack of packs) {
    if (stopped) break;
    const safePackName = sanitizeAndRedactText(pack.name).slice(0, MAX_PACK_NAME_LENGTH);
    const safeFile = sanitizeAndRedactText(file).slice(0, 2048);
    for (const rule of pack.rules) {
      if (stopped) break;
      for (let index = 0; index < lines.length; index += 1) {
        const line = lines[index];
        if (evaluations >= maxEvaluations || scannedCharacters + line.length > maxCharacters) {
          reasons.add('custom-pack-evaluations');
          stopped = true;
          break;
        }
        evaluations += 1;
        scannedCharacters += line.length;
        if (budget) {
          budget.remainingEvaluations -= 1;
          budget.remainingCharacters -= line.length;
        }
        if (!RegExp.prototype.test.call(rule.regex, line)) continue;
        findings.push({
          ruleId: sanitizeAndRedactText(rule.id).slice(0, 64),
          ruleName: sanitizeAndRedactText(rule.name).slice(0, MAX_RULE_NAME_LENGTH),
          severity: rule.severity,
          message: (sanitizeAndRedactText(rule.message).slice(0, MAX_MESSAGE_LENGTH) + ' (pack: ' + safePackName + ')').slice(0, 1200),
          file: safeFile, line: index + 1, snippet: sanitizeAndRedactSnippet(line), pack: safePackName
        });
        if (findings.length >= maxFindings) {
          reasons.add('findings');
          stopped = true;
          break;
        }
      }
    }
  }
  return { findings, truncated: reasons.size > 0, truncationReasons: [...reasons] };
}

export function applyRulePacks(text, file, packs, options = {}) {
  const result = applyRulePacksDetailed(text, file, packs, options);
  Object.defineProperties(result.findings, {
    truncated: { value: result.truncated },
    truncationReasons: { value: result.truncationReasons }
  });
  return result.findings;
}
