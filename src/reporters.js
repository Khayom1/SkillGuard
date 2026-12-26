import { RULES } from './rules.js';
import { normalizeReportForOutput } from './scanner.js';
import { sanitizeAndRedactText, sanitizeAndRedactSnippet } from './sanitize.js';

const COLOR = {
  reset: '\u001b[0m', bold: '\u001b[1m', red: '\u001b[31m', yellow: '\u001b[33m', cyan: '\u001b[36m', green: '\u001b[32m', gray: '\u001b[90m'
};


const MARKDOWN_TICK = String.fromCharCode(96);

function markdownInline(value) {
  return sanitizeAndRedactText(value)
    .replace(/\r?\n/gu, ' ')
    .replace(/([\\*_{}\[\]()#+.!|<>~-])/gu, '\\$1')
    .replaceAll(MARKDOWN_TICK, '\\' + MARKDOWN_TICK);
}

function markdownCode(value) {
  const text = sanitizeAndRedactText(value).replace(/\r?\n/gu, ' ');
  const runs = text.match(new RegExp(MARKDOWN_TICK + '+', 'g')) ?? [];
  const longest = runs.reduce((max, run) => Math.max(max, run.length), 0);
  const delimiter = MARKDOWN_TICK.repeat(Math.max(1, longest + 1));
  const padding = text.startsWith(MARKDOWN_TICK) || text.endsWith(MARKDOWN_TICK) ? ' ' : '';
  return delimiter + padding + text + padding + delimiter;
}

function markdownBlock(value) {
  const text = sanitizeAndRedactSnippet(value, 2048);
  const runs = text.match(new RegExp(MARKDOWN_TICK + '+', 'g')) ?? [];
  const longest = runs.reduce((max, run) => Math.max(max, run.length), 0);
  const fence = MARKDOWN_TICK.repeat(Math.max(3, longest + 1));
  return fence + '\n' + text + '\n' + fence;
}

function artifactUri(value) {
  const normalized = sanitizeAndRedactText(value).replaceAll('\\', '/');
  return normalized.split('/').map((segment) => {
    try { return encodeURIComponent(segment); }
    catch { return encodeURIComponent(segment.replace(/[\uD800-\uDFFF]/gu, '�')); }
  }).join('/');
}

function paint(text, color, enabled) { return enabled ? `${COLOR[color]}${text}${COLOR.reset}` : text; }

export function formatText(report, options = {}) {
  report = normalizeReportForOutput(report);
  const color = options.color === true;
  const { summary } = report;
  const lines = [];
  lines.push(`${paint('SkillGuard', 'bold', color)} ${paint('Security audit', 'gray', color)}`);
  const rating = summary.score === null ? paint('Score unavailable · no files inspected', 'yellow', color) : `${paint(`${summary.score}/100`, summary.score >= 80 ? 'green' : summary.score >= 60 ? 'yellow' : 'red', color)}  Grade ${summary.grade}`;
  lines.push(`${rating}  ·  ${summary.filesScanned} files  ·  ${summary.findings} findings`);
  lines.push(`Critical ${summary.critical}  High ${summary.high}  Medium ${summary.medium}  Low ${summary.low}  ·  ${summary.skipped} skipped  ·  ${summary.complete ? 'complete' : 'incomplete'}`);
  if (summary.analysisTruncated) lines.push(paint('INCOMPLETE ANALYSIS: safety budget reached (' + (summary.truncationReasons.join(', ') || 'unknown') + '); findings shown are partial (limit ' + summary.findingsLimit + ').', 'yellow', color));
  if (summary.skippedTruncated) lines.push(paint('Skipped-item details were capped; the skipped count above is the total.', 'yellow', color));
  lines.push('');
  if (!report.findings.length && summary.filesScanned > 0) lines.push(paint('No findings matched SkillGuard rules.', 'green', color));
  for (const item of report.findings) {
    const severityColor = item.severity === 'critical' || item.severity === 'high' ? 'red' : item.severity === 'medium' ? 'yellow' : 'cyan';
    lines.push(`${paint(item.severity.toUpperCase(), severityColor, color)} ${paint(item.ruleId, 'bold', color)} ${item.file}:${item.line}`);
    lines.push(`  ${item.message}`);
    if (item.snippet) lines.push(`  ${paint(item.snippet, 'gray', color)}`);
  }
  if (report.skipped.length) {
    lines.push('');
    lines.push(`${report.skipped.length} skipped item(s):`);
    for (const item of report.skipped.slice(0, 20)) lines.push(`  ${item.file}: ${item.reason}`);
    if (report.skipped.length > 20) lines.push(`  …and ${report.skipped.length - 20} more`);
  }
  if (report.provenance?.git?.commit) {
    lines.push(paint(`Local git ${report.provenance.git.commit.slice(0, 12)} · scanner ${report.provenance.scannerVersion}`, 'gray', color));
  }
  if (report.provenance?.contentHashesTruncated) lines.push(paint('Provenance hashes omitted: ' + report.provenance.contentHashesOmitted + ' (2,000-file cap).', 'yellow', color));
  lines.push('');
  lines.push(paint('Note: SkillGuard is rule-based static analysis, not proof that a skill is safe or malicious.', 'gray', color));
  return lines.join('\n');
}

export function toMarkdown(report) {
  report = normalizeReportForOutput(report);
  const { summary } = report;
  const lines = [];
  lines.push('# SkillGuard security audit');
  lines.push('');
  lines.push(summary.score === null ? '- Score: **Unavailable** (no files inspected)' : '- Score: **' + summary.score + '/100** (grade ' + markdownInline(summary.grade) + ')');
  lines.push('- Files: ' + summary.filesScanned);
  lines.push('- Findings: ' + summary.findings + ' (critical ' + summary.critical + ', high ' + summary.high + ', medium ' + summary.medium + ', low ' + summary.low + ')');
  lines.push('- Skipped: ' + summary.skipped + ' · ' + (summary.complete ? 'complete' : 'incomplete'));
  if (summary.analysisTruncated) lines.push('- Analysis truncated: **yes** (limit ' + summary.findingsLimit + '; ' + markdownInline(summary.truncationReasons.join(', ') || 'safety budget') + '). This report is partial.');
  if (summary.skippedTruncated) lines.push('- Skipped-item details were capped; the count above is the total.');
  if (summary.suppressed) lines.push('- Suppressed by baseline: ' + summary.suppressed);
  if (report.provenance) {
    lines.push('- Scanner: ' + markdownInline(report.provenance.scannerVersion));
    lines.push('- Scanned at: ' + markdownInline(report.provenance.scannedAt));
    if (report.provenance.git?.commit) {
      lines.push('- Local git: ' + markdownCode(report.provenance.git.commit) + (report.provenance.git.ref ? ' (' + markdownInline(report.provenance.git.ref) + ')' : ''));
    }
    if (report.provenance.contentHashesTruncated) lines.push('- Provenance hashes omitted: ' + report.provenance.contentHashesOmitted + ' (2,000-file cap).');
  }
  lines.push('');
  if (!report.findings.length && summary.filesScanned > 0) lines.push('No findings matched SkillGuard rules.');
  for (const item of report.findings) {
    lines.push('## ' + markdownInline(item.severity.toUpperCase()) + ' ' + markdownInline(item.ruleId));
    lines.push('');
    lines.push('- Location: ' + markdownCode(item.file + ':' + item.line));
    lines.push('- Confidence: ' + markdownInline(item.confidence) + ' (' + markdownInline(item.evidence) + ')');
    lines.push('- ' + markdownInline(item.message));
    if (item.snippet) {
      lines.push('');
      lines.push(markdownBlock(item.snippet));
    }
    lines.push('');
  }
  if (report.skipped.length) {
    lines.push('## Skipped');
    lines.push('');
    for (const item of report.skipped.slice(0, 20)) {
      lines.push('- ' + markdownCode(item.file) + ': ' + markdownInline(item.reason));
    }
  }
  lines.push('');
  lines.push('> SkillGuard is heuristic static analysis. A clean report does not prove a skill is safe.');
  return lines.join('\n');
}

export function toSarif(report) {
  report = normalizeReportForOutput(report);
  const builtinIds = new Set(RULES.map((rule) => rule.id));
  const customRules = new Map();
  for (const finding of report.findings) {
    if (builtinIds.has(finding.ruleId) || customRules.has(finding.ruleId)) continue;
    const level = finding.severity === 'critical' || finding.severity === 'high' ? 'error' : finding.severity === 'medium' ? 'warning' : 'note';
    customRules.set(finding.ruleId, {
      id: finding.ruleId,
      name: finding.ruleName || finding.ruleId,
      shortDescription: { text: 'Custom rule metadata supplied by the report.' },
      fullDescription: { text: 'This rule was supplied by a local SkillGuard rule pack or the public report API.' },
      defaultConfiguration: { level },
      properties: { tags: ['security', 'custom-rule'], precision: 'low' }
    });
  }
  const rules = RULES.map((rule) => ({
    id: rule.id,
    name: rule.name,
    shortDescription: { text: rule.short },
    fullDescription: { text: rule.description },
    defaultConfiguration: { level: rule.severity === 'critical' || rule.severity === 'high' ? 'error' : rule.severity === 'medium' ? 'warning' : 'note' },
    properties: { tags: ['security', 'ai-agent-skills'], precision: 'medium' }
  })).concat([...customRules.values()]);
  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [{
      tool: { driver: { name: 'SkillGuard', semanticVersion: report.version, informationUri: 'https://github.com/Khayom1/SkillGuard', rules } },
      results: report.findings.map((finding) => ({
        ruleId: finding.ruleId,
        level: finding.severity === 'critical' || finding.severity === 'high' ? 'error' : finding.severity === 'medium' ? 'warning' : 'note',
        message: { text: finding.message },
        locations: [{ physicalLocation: {
          artifactLocation: { uri: artifactUri(finding.file) },
          region: { startLine: Math.max(1, finding.line) }
        } }],
        partialFingerprints: { primaryLocationLineHash: finding.ruleId + ':' + finding.file + ':' + finding.line },
        properties: {
          confidence: finding.confidence,
          evidence: finding.evidence,
          ...(finding.pack ? { pack: finding.pack } : {})
        }
      })),
      properties: { score: report.summary.score, filesScanned: report.summary.filesScanned, scanComplete: report.summary.complete, analysisTruncated: report.summary.analysisTruncated, findingsTruncated: report.summary.findingsTruncated, findingsLimit: report.summary.findingsLimit, truncationReasons: report.summary.truncationReasons, skipped: report.summary.skipped, skippedTruncated: report.summary.skippedTruncated, provenanceContentHashesTruncated: report.provenance?.contentHashesTruncated ?? false, provenanceContentHashesOmitted: report.provenance?.contentHashesOmitted ?? 0 }
    }]
  };
}
