import { analyzeFile as baseAnalyzeFile, createReport, getRule } from './scanner.js';
import { analyzeDataFlow } from './dataflow.js';
import { applyRulePacks } from './packs.js';
import { RULES } from './rules.js';
import { sanitizeAndRedactText, sanitizeAndRedactSnippet } from './sanitize.js';

const RULE_BY_ID = new Map(RULES.map((rule) => [rule.id, rule]));

/**
 * Full file analysis: core scanner + SG022 data-flow + optional custom packs.
 */
export function analyzeFile(input, options = {}) {
  const findings = baseAnalyzeFile(input);
  const filePath = input.filePath ? String(input.filePath).split('\\').join('/') : '<input>';
  const safeFilePath = sanitizeAndRedactText(filePath).slice(0, 2048);
  const text = String(input.content ?? '');

  for (const item of analyzeDataFlow({ filePath, content: text })) {
    const rule = RULE_BY_ID.get('SG022');
    if (rule) {
      findings.push({
        ruleId: 'SG022',
        ruleName: rule.name,
        severity: rule.severity,
        confidence: 'heuristic',
        evidence: 'intra-file-taint',
        message: sanitizeAndRedactText(item.message).slice(0, 2048),
        file: safeFilePath,
        line: item.line,
        snippet: sanitizeAndRedactSnippet(item.snippet)
      });
    }
  }

  if (options.packs?.length) {
    findings.push(...applyRulePacks(text, filePath, options.packs));
  }

  return findings;
}

export { createReport, getRule };
