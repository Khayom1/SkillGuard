import path from 'node:path';
import { readRegularFile } from './safe-fs.js';
import { sanitizeAndRedactText, sanitizeAndRedactSnippet } from './sanitize.js';

/**
 * Load a SkillGuard rule pack (JSON).
 * Schema:
 * {
 *   schemaVersion: 1,
 *   name: string,
 *   rules: [{ id, severity, message, pattern, flags? }]
 * }
 * Patterns are JavaScript RegExp sources, evaluated offline only.
 */
export async function loadRulePack(filePath) {
  const absolute = path.resolve(filePath);
  const result = await readRegularFile(absolute, { maxBytes: 2 * 1024 * 1024 });
  if (result.oversized) throw new Error('Rule pack exceeds size limit.');
  const doc = JSON.parse(result.bytes.toString('utf8'));
  if (!doc || doc.schemaVersion !== 1 || !Array.isArray(doc.rules)) {
    throw new Error('Rule pack must have schemaVersion=1 and rules[].');
  }
  const compiled = [];
  for (const rule of doc.rules) {
    if (!rule?.id || !rule?.pattern || !rule?.severity || !rule?.message) {
      throw new Error('Each pack rule requires id, pattern, severity, message.');
    }
    if (!/^[A-Za-z0-9._-]{2,64}$/.test(rule.id)) {
      throw new Error(`Invalid pack rule id: ${rule.id}`);
    }
    if (!['critical', 'high', 'medium', 'low'].includes(rule.severity)) {
      throw new Error(`Invalid severity for pack rule ${rule.id}`);
    }
    let regex;
    try {
      regex = new RegExp(rule.pattern, rule.flags ?? 'i');
    } catch (error) {
      throw new Error(`Invalid regex in pack rule ${rule.id}: ${error.message}`);
    }
    compiled.push({
      id: rule.id,
      severity: rule.severity,
      message: rule.message,
      name: rule.name ?? rule.id,
      regex
    });
  }
  return { name: doc.name ?? path.basename(absolute), rules: compiled, path: absolute };
}

export function applyRulePacks(text, file, packs) {
  const findings = [];
  if (!packs?.length) return findings;
  const lines = String(text).split(/\r?\n/);
  for (const pack of packs) {
    const safePackName = sanitizeAndRedactText(pack.name ?? 'custom pack').slice(0, 120);
    const safeFile = sanitizeAndRedactText(file).slice(0, 2048);
    for (const rule of pack.rules) {
      lines.forEach((line, index) => {
        rule.regex.lastIndex = 0;
        if (rule.regex.test(line)) {
          findings.push({
            ruleId: sanitizeAndRedactText(rule.id).slice(0, 64),
            ruleName: sanitizeAndRedactText(rule.name ?? rule.id).slice(0, 160),
            severity: ['critical', 'high', 'medium', 'low'].includes(rule.severity) ? rule.severity : 'low',
            message: (sanitizeAndRedactText(rule.message).slice(0, 1000) + ' (pack: ' + safePackName + ')').slice(0, 1200),
            file: safeFile,
            line: index + 1,
            snippet: sanitizeAndRedactSnippet(line),
            pack: safePackName
          });
        }
      });
    }
  }
  return findings;
}
