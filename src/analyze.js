import { analyzeFileDetailed as baseAnalyzeFileDetailed, createReport, getRule, DEFAULT_MAX_FINDINGS, MAX_FINDINGS_LIMIT, MAX_ANALYSIS_LINES_PER_FILE, MAX_ANALYSIS_BYTES_PER_FILE } from './scanner.js';
import { analyzeDataFlow } from './dataflow.js';
import { applyRulePacksDetailed } from './packs.js';
import { RULES } from './rules.js';
import { sanitizeAndRedactText, sanitizeAndRedactSnippet } from './sanitize.js';

const RULE_BY_ID = new Map(RULES.map((rule) => [rule.id, rule]));

function addReason(findings, reasons, reason) {
  reasons.add(reason);
  findings.truncated = true;
  findings.truncationReasons.add(reason);
}

export function analyzeFileDetailed(input, options = {}) {
  const maxFindings = options.maxFindings ?? DEFAULT_MAX_FINDINGS;
  if (!Number.isSafeInteger(maxFindings) || maxFindings < 1 || maxFindings > MAX_FINDINGS_LIMIT) throw new RangeError('maxFindings must be a positive safe integer no greater than ' + MAX_FINDINGS_LIMIT + '.');
  const base = baseAnalyzeFileDetailed(input, { maxFindings, maxLines: options.maxLines, maxBytes: options.maxBytes ?? MAX_ANALYSIS_BYTES_PER_FILE });
  const findings = base.findings;
  const reasons = new Set(base.truncationReasons);
  const filePath = input.filePath ? String(input.filePath).split('\\').join('/') : '<input>';
  const safeFilePath = sanitizeAndRedactText(filePath).slice(0, 2048);
  const text = String(input.content ?? '');

  if (!reasons.has('findings') && findings.length < maxFindings) {
    const dataFlowFindings = analyzeDataFlow({ filePath, content: text }, { maxFindings: maxFindings - findings.length, maxLines: options.maxLines, maxBytes: options.maxBytes ?? MAX_ANALYSIS_BYTES_PER_FILE });
    for (const item of dataFlowFindings) {
      if (findings.length >= maxFindings) { addReason(findings, reasons, 'findings'); break; }
      const rule = RULE_BY_ID.get('SG022');
      if (rule) findings.push({
        ruleId: 'SG022', ruleName: rule.name, severity: rule.severity,
        confidence: 'heuristic', evidence: 'intra-file-taint',
        message: sanitizeAndRedactText(item.message).slice(0, 2048),
        file: safeFilePath, line: item.line, snippet: sanitizeAndRedactSnippet(item.snippet)
      });
      if (findings.length >= maxFindings) addReason(findings, reasons, 'findings');
    }
    if (dataFlowFindings.truncated) {
      for (const reason of dataFlowFindings.truncationReasons) addReason(findings, reasons, reason);
    }
  }

  if (options.packs?.length && !reasons.has('findings') && findings.length < maxFindings) {
    const packResult = applyRulePacksDetailed(text, filePath, options.packs, {
      maxFindings: maxFindings - findings.length,
      maxEvaluations: options.maxPackEvaluations,
      maxCharacters: options.maxPackCharacters,
      maxLines: options.maxLines,
      maxBytes: options.maxBytes ?? MAX_ANALYSIS_BYTES_PER_FILE,
      packBudget: options.packBudget
    });
    for (const item of packResult.findings) {
      if (findings.length >= maxFindings) { addReason(findings, reasons, 'findings'); break; }
      findings.push(item);
      if (findings.length >= maxFindings) addReason(findings, reasons, 'findings');
    }
    for (const reason of packResult.truncationReasons) addReason(findings, reasons, reason);
  }
  return { findings, truncated: reasons.size > 0, truncationReasons: [...reasons] };
}

export function analyzeFile(input, options = {}) {
  return analyzeFileDetailed(input, options).findings;
}

export { createReport, getRule, DEFAULT_MAX_FINDINGS, MAX_FINDINGS_LIMIT, MAX_ANALYSIS_LINES_PER_FILE, MAX_ANALYSIS_BYTES_PER_FILE };
