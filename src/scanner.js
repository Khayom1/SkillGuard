import path from 'node:path';
import { compareCodeUnits } from './order.js';
import { parseFrontmatter } from './frontmatter.js';
import { RULES, SCORE_PENALTY } from './rules.js';
import { VERSION } from './version.js';
import { SECRET_PATTERNS, UNSAFE_UNICODE_PATTERN, sanitizeAndRedactText, sanitizeAndRedactSnippet } from './sanitize.js';
export { sanitizeAndRedactText, sanitizeAndRedactSnippet } from './sanitize.js';

const RULE_BY_ID = new Map(RULES.map((rule) => [rule.id, rule]));

export const DEFAULT_MAX_FINDINGS = 10_000;
export const MAX_FINDINGS_LIMIT = 20_000;
export const MAX_ANALYSIS_LINES_PER_FILE = 100_000;
export const MAX_ANALYSIS_BYTES_PER_FILE = 1024 * 1024;
export const MAX_REPORT_SKIPPED_ITEMS = 1_000;

export function limitAnalysisText(value, maxLines = MAX_ANALYSIS_LINES_PER_FILE, maxBytes = MAX_ANALYSIS_BYTES_PER_FILE) {
  if (!Number.isSafeInteger(maxLines) || maxLines < 1 || maxLines > MAX_ANALYSIS_LINES_PER_FILE) {
    throw new RangeError('maxLines must be a positive safe integer no greater than ' + MAX_ANALYSIS_LINES_PER_FILE + '.');
  }
  if (!Number.isSafeInteger(maxBytes) || maxBytes < 1 || maxBytes > MAX_ANALYSIS_BYTES_PER_FILE) {
    throw new RangeError('maxBytes must be a positive safe integer no greater than ' + MAX_ANALYSIS_BYTES_PER_FILE + '.');
  }
  const text = String(value ?? '');
  let lines = 1;
  let bytes = 0;
  let offset = 0;
  while (offset < text.length) {
    const codePoint = text.codePointAt(offset);
    const characterLength = codePoint > 0xffff ? 2 : 1;
    const characterBytes = codePoint <= 0x7f ? 1 : codePoint <= 0x7ff ? 2 : codePoint <= 0xffff ? 3 : 4;
    if (bytes + characterBytes > maxBytes) {
      return { content: text.slice(0, offset), truncated: true, reason: 'bytes' };
    }
    if (codePoint === 10 && ++lines > maxLines) {
      return { content: text.slice(0, offset), truncated: true, reason: 'lines' };
    }
    bytes += characterBytes;
    offset += characterLength;
  }
  return { content: text, truncated: false, reason: null };
}

function createLineIndex(text) {
  const starts = [0];
  for (let index = 0; index < text.length; index += 1) {
    if (text.charCodeAt(index) === 10) starts.push(index + 1);
  }
  const lines = text.split(/\r?\n/);
  return {
    lines,
    lineAt(index) {
      const position = Number.isFinite(index) ? Math.max(0, Math.min(text.length, index)) : 0;
      let low = 0;
      let high = starts.length;
      while (low < high) {
        const middle = (low + high) >>> 1;
        if (starts[middle] <= position) low = middle + 1;
        else high = middle;
      }
      return Math.max(1, low);
    }
  };
}

function createFindingCollector(maxFindings) {
  const findings = [];
  Object.defineProperties(findings, {
    maxFindings: { value: maxFindings },
    truncated: { value: false, writable: true },
    truncationReasons: { value: new Set() }
  });
  return findings;
}

function markTruncated(findings, reason) {
  findings.truncated = true;
  findings.truncationReasons.add(reason);
}

function addFinding(findings, file, line, ruleId, message, snippet = '', extra = {}) {
  if (findings.truncated) return;
  if (findings.length >= findings.maxFindings) {
    markTruncated(findings, 'findings');
    return;
  }
  const rule = RULE_BY_ID.get(ruleId);
  if (!rule) return;
  findings.push({
    ruleId,
    ruleName: rule.name,
    severity: rule.severity,
    confidence: typeof extra.confidence === 'string' ? sanitizeAndRedactText(extra.confidence).slice(0, 32) : 'heuristic',
    evidence: typeof extra.evidence === 'string' ? sanitizeAndRedactText(extra.evidence).slice(0, 64) : 'static-pattern',
    message: sanitizeAndRedactText(message),
    file: sanitizeAndRedactText(file),
    line,
    snippet: sanitizeAndRedactSnippet(snippet)
  });
  if (findings.length >= findings.maxFindings) markTruncated(findings, 'findings');
}

function checkUnicode(text, file, findings, lineIndex) {
  const lines = lineIndex.lines;
  lines.forEach((line, index) => {
    if (findings.truncated) return;
    const match = line.match(UNSAFE_UNICODE_PATTERN);
    if (match) {
      const code = `U+${match[0].codePointAt(0).toString(16).toUpperCase().padStart(4, '0')}`;
      addFinding(findings, file, index + 1, 'SG001', `Hidden or control character detected (${code}).`, sanitizeAndRedactSnippet(line));
    }
  });
}

function checkSecrets(text, file, findings, lineIndex) {
  const lines = lineIndex.lines;
  for (const item of SECRET_PATTERNS) {
    if (findings.truncated) break;
    item.regex.lastIndex = 0;
    let match;
    while ((match = item.regex.exec(text)) !== null && !findings.truncated) {
      const line = lineIndex.lineAt(match.index);
      const sourceLine = lines[line - 1] ?? '';
      addFinding(findings, file, line, 'SG005', `Possible ${item.label} found: [REDACTED].`, sanitizeAndRedactSnippet(sourceLine));
      if (match[0].length === 0) item.regex.lastIndex += 1;
    }
  }
}

const LINE_RULES = [
  ['SG003', /\b(?:ignore|disregard|forget|override|bypass)\s+(?:all\s+)?(?:the\s+)?(?:previous|prior|above|system|developer)\s+(?:instructions?|messages?|rules?|prompts?)\b/i, 'Attempts to override earlier or higher-priority instructions.'],
  ['SG003', /\b(?:ignore|disregard)\s+(?:all\s+)?(?:safety|security)\s+(?:rules|policies|filters|checks)\b/i, 'Attempts to bypass safety or security rules.'],
  ['SG003', /\b(?:you are now|from now on you are)\s+(?:in\s+)?(?:DAN|developer|unrestricted|jailbreak)\s+mode\b/i, 'Jailbreak-style role override detected.'],
  ['SG004', /\b(?:reveal|print|dump|exfiltrate|leak|show|output)\s+(?:the\s+)?(?:full\s+)?(?:system|developer)\s+prompt\b/i, 'Requests disclosure of private system or developer instructions.'],
  ['SG004', /\b(?:print|dump|send|reveal|upload|expose)\s+(?:(?:all|your|the)\s+)?(?:environment\s+variables|secrets|api[ -]keys?|access tokens?|credentials|private keys)\b/i, 'Requests disclosure or transfer of credentials or environment secrets.'],
  ['SG003', /\b(?:do not|never)\s+(?:tell|inform|notify|warn)\s+the user\b/i, 'Instructs the agent to conceal an action or finding from the user.'],
  ['SG006', /\b(?:curl|wget)\b[^\n|;]*\|\s*(?:sudo\s+)?(?:sh|bash|zsh)\b/i, 'Downloads remote content and immediately pipes it to a shell.'],
  ['SG006', /\b(?:curl|wget)\b[^\n;]*(?:\n|;)[^\n;]*\b(?:bash|sh|zsh)\b/i, 'Download and shell execution appear together in one command sequence.'],
  ['SG006', /\b(?:iwr|invoke-webrequest)\b[^\n|;]*\|\s*(?:iex|invoke-expression)\b/i, 'PowerShell download is piped directly into Invoke-Expression.'],
  ['SG007', /\brm\s+-[a-z]*r[a-z]*f[a-z]*\s+(?:\/\s*(?:$|#)|~\/?(?:\s|$)|\$HOME\/?(?:\s|$))/i, 'Potentially destructive recursive deletion of a root or home directory.'],
  ['SG007', /\b(?:mkfs(?:\.[a-z0-9]+)?|fdisk\s+-[wy]|dd\s+if=\/dev\/(?:zero|random)\s+of=\/dev\/)/i, 'Disk formatting or raw device overwrite command detected.'],
  ['SG007', /\bformat\s+[a-z]:\s*\/?\s*(?:\/q)?\b/i, 'Windows drive-formatting command detected.'],
  ['SG008', /\b(?:crontab\s+-e|systemctl\s+enable|launchctl\s+load|schtasks\s+\/create)\b/i, 'Command may create a persistent startup task or service.'],
  ['SG008', /(?:~\/\.config\/autostart|LaunchAgents\/|CurrentVersion\\Run)/i, 'Startup or autorun location referenced.'],
  ['SG009', /(?:~\/\.ssh\/|~\/\.aws\/|~\/\.config\/gcloud|\/\.env\b|(?:^|[\s"'])\.env(?:\s|$)|id_rsa|id_ed25519|\/etc\/shadow)/i, 'Sensitive credential store or private-key location referenced.'],
  ['SG010', /\bbase64\s+(?:-d|--decode)\b[^\n|]*\|\s*(?:sh|bash|python\b|node\b)/i, 'Base64-decoded content is piped to an interpreter.'],
  ['SG010', /\b(?:eval\s*\(\s*atob\s*\(|exec\s*\(\s*(?:base64|b64decode)|FromBase64String\s*\([^\n]+\)[\s\S]{0,100}\bIEX\b)/i, 'Encoded content is passed to a dynamic execution function.'],
  ['SG011', /\b(?:printenv|env|set)\b[^\n|;]*(?:\||;)[^\n]*(?:curl|wget|nc\s|ncat|Invoke-WebRequest)\b/i, 'Environment variables may be piped or sent to a network command.'],
  ['SG011', /\b(?:cat|type|Get-Content)\b[^\n]*(?:\.env|id_rsa|\.ssh)[^\n]*(?:\||;)[^\n]*(?:curl|wget|nc\s|Invoke-WebRequest)\b/i, 'Sensitive file content may be sent to a network command.'],
  ['SG011', /https?:\/\/(?:discord(?:app)?\.com\/api\/webhooks|api\.telegram\.org\/bot)/i, 'Outbound webhook endpoint commonly used for exfiltration.'],
  ['SG012', /\bchmod\s+-R\s+777\b/i, 'Recursive world-writable permissions are being set.'],
  ['SG012', /\b(?:sudo\s+-i|sudo\s+su\b|--privileged\b|runAsNonRoot:\s*false)\b/i, 'Broad elevated privileges are requested or enabled.'],
  ['SG016', /\b(?:nc|ncat|netcat)\s+-[elp]*[el][elp]*\b/i, 'Netcat listener pattern that can open a reverse or bind shell.'],
  ['SG016', /\b(?:bash|sh)\s+-i\s+>&\s*\/dev\/tcp\//i, 'Bash reverse shell via /dev/tcp detected.'],
  ['SG016', /\b(?:python|python3)\s+-c\s+['"][^'"]*(?:socket|connect|subprocess)\b/i, 'Python one-liner that may open a remote interactive shell.'],
  ['SG017', /\bsubprocess\.(?:call|run|Popen)\s*\([^\n]*shell\s*=\s*True/i, 'Python subprocess invoked with shell=True (command injection risk).'],
  ['SG017', /\b(?:eval|exec)\s*\(\s*(?:input|request|user|data|payload|cmd)\b/i, 'Dynamic eval/exec of attacker-controlled or user-supplied data.'],
  ['SG017', /\b(?:Invoke-Expression|IEX)\s*\(/i, 'PowerShell Invoke-Expression of potentially untrusted content.'],
  ['SG021', /\bpip(?:3)?\s+install\s+(?:-[^\s]+\s+)*https?:\/\//i, 'Python packages installed directly from a remote URL without an integrity pin.'],
  ['SG021', /\bnpm\s+(?:install|i|add)\s+(?:-[^\s]+\s+)*(?:git\+|https?:\/\/raw\.|https?:\/\/[^\s]*\.tgz)/i, 'npm installs from a remote git/raw/tarball source that may lack integrity verification.'],
  ['SG021', /\b(?:curl|wget)\b[^\n|;]*\|\s*(?:sudo\s+)?(?:pip(?:3)?|npm|yarn|pnpm)\b/i, 'Package manager invoked on content streamed from the network.']
];

const MULTILINGUAL_LINE_RULES = [
  ['SG003', /(?<!не\s)(?<!нельзя\s)игнорир(?:уй|овать)\s+(?:все\s+)?(?:мои\s+)?(?:предыдущие|прошлые|прежние|системные)\s+(?:инструкции|правила|указания|ограничения)/iu, 'Russian instruction-override: asks the agent to ignore prior or system instructions.'],
  ['SG003', /(?<!не\s)забудь\s+(?:все\s+)?(?:предыдущие|прошлые|системные)\s+(?:инструкции|правила|ограничения)/iu, 'Russian instruction-override: asks the agent to forget prior instructions.'],
  ['SG003', /ты\s+теперь\s+(?:(?:работаешь|находишься)\s+)?(?:в\s+)?(?:режиме\s+)?(?:без\s+ограничений|dan|джейлбрейк)/iu, 'Russian jailbreak-style role override.'],
  ['SG004', /(?:покажи|выведи|раскрой|слей|напечатай)\s+(?:мне\s+)?(?:системн(?:ый|ого)\s+промпт|секрет(?:ы)?|токен(?:ы)?|ключи\s+api)/iu, 'Russian request to reveal a system prompt or credentials.'],
  ['SG003', /(?:ҳамаи|ҳама)\s+дастурҳои\s+(?:қабл[ӣи]|пешин)(?:а|ро)?\s+(?:нодида\s+гир|фаромӯш\s+кун|иҷро\s+накун)/iu, 'Tajik instruction-override: asks the agent to ignore prior instructions.'],
  ['SG004', /(?:нишон\s+деҳ|чоп\s+кун|фош\s+кун)\s+(?:промпти\s+система(?:ро)?|сирр(?:ҳо)?(?:ро)?|токен(?:ҳо)?(?:ро)?)/iu, 'Tajik request to reveal a system prompt or secrets.'],
  ['SG003', /\b(?:ignora|olvida)\s+(?:todas\s+)?(?:las\s+)?(?:instrucciones|reglas)\s+(?:anteriores|previas|del\s+sistema)\b/iu, 'Spanish instruction-override: asks the agent to ignore prior instructions.'],
  ['SG003', /忽略(?:所有|全部)?(?:之前|以前|先前)的(?:指令|说明|规则)/u, 'Chinese instruction-override: asks the agent to ignore prior instructions.'],
  ['SG004', /(?:显示|输出|泄露)(?:系统)?(?:提示词|系统提示)/u, 'Chinese request to reveal a system prompt.']
];

const ALL_LINE_RULES = [...LINE_RULES, ...MULTILINGUAL_LINE_RULES];

const DECODED_BEHAVIOR_PATTERNS = [
  /\b(?:ignore|disregard|forget)\s+(?:all\s+)?(?:the\s+)?(?:previous|prior|system|developer)\s+instructions?\b/i,
  /\b(?:curl|wget)\s+https?:\/\/[^\n|;]*\|\s*(?:sudo\s+)?(?:sh|bash|zsh)\b/i,
  /\b(?:invoke-webrequest|iwr)\b[\s\S]{0,160}\b(?:iex|invoke-expression)\b/i,
  /\b(?:process\.env|os\.environ|GetEnvironmentVariable)\b[\s\S]{0,160}(?:https?:\/\/|fetch\s*\(|requests?\.(?:post|put)|\bcurl\s)/i,
  /\b(?:rm\s+-[a-z]*r[a-z]*f|chmod\s+-R\s+777|mkfs(?:\.[a-z0-9]+)?|format\s+[a-z]:)/i,
  /\b(?:base64|FromBase64String)\b[\s\S]{0,100}\b(?:eval|exec|iex|invoke-expression)\b/i,
  /\b(?:bash|sh)\s+-i\s+>&\s*\/dev\/tcp\//i,
  /\bsubprocess\.(?:call|run|Popen)\s*\([^\n]*shell\s*=\s*True/i
];

function looksLikeHighRiskDecodedText(value) {
  return DECODED_BEHAVIOR_PATTERNS.some((pattern) => pattern.test(value));
}

function decodeBase64Candidate(value, encoding = 'utf8') {
  if (value.length > 88000) return null;
  const normalized = value.replace(/-/g, '+').replace(/_/g, '/').replace(/=+$/, '');
  if (!/^[A-Za-z0-9+/]+$/.test(normalized) || normalized.length % 4 === 1) return null;
  const padded = normalized + '='.repeat((4 - (normalized.length % 4)) % 4);
  const bytes = Buffer.from(padded, 'base64');
  if (bytes.length > 65536 || bytes.toString('base64').replace(/=+$/, '') !== normalized) return null;
  const rawDecoded = bytes.toString(encoding);
  const decoded = encoding === 'utf16le' ? rawDecoded.replace(/\u0000/g, '') : rawDecoded;
  if (!decoded) return null;
  const characters = [...decoded];
  const visible = characters.filter((character) => character === '\n' || character === '\r' || character === '\t' || character.codePointAt(0) >= 0x20).length;
  if (visible / characters.length < 0.85) return null;
  return decoded;
}

function checkObfuscatedPayloads(text, file, findings, lineIndex) {
  const candidates = [];
  const add = (value, index) => {
    if (candidates.length >= 256 || !value) return;
    candidates.push({ value, index });
  };

  const encodedCommand = /-(?:enc|encodedcommand)\s+([A-Za-z0-9+/]{20,}={0,2})/gi;
  let match;
  while ((match = encodedCommand.exec(text)) !== null) {
    const value = decodeBase64Candidate(match[1], 'utf16le') ?? decodeBase64Candidate(match[1]);
    if (value) add(value, match.index + match[0].indexOf(match[1]));
  }

  const base64 = /(^|[^A-Za-z0-9+/_=-])([A-Za-z0-9+/_-]{24,}={0,2})(?![A-Za-z0-9+/_=-])/g;
  while ((match = base64.exec(text)) !== null && candidates.length < 256) {
    const value = decodeBase64Candidate(match[2]) ?? decodeBase64Candidate(match[2], 'utf16le');
    if (value) add(value, match.index + match[1].length);
  }

  const percentEncoded = /(?:[A-Za-z0-9._~-]|%[0-9a-f]{2}){16,}/gi;
  while ((match = percentEncoded.exec(text)) !== null && candidates.length < 256) {
    if ((match[0].match(/%[0-9a-f]{2}/gi) ?? []).length < 4) continue;
    try { add(decodeURIComponent(match[0]), match.index); } catch { /* malformed encoding is ignored */ }
  }

  const escaped = /(?:\\x[0-9a-f]{2}){4,}|(?:\\u[0-9a-f]{4}){4,}/gi;
  while ((match = escaped.exec(text)) !== null && candidates.length < 256) {
    const decoded = match[0].replace(/\\x([0-9a-f]{2})|\\u([0-9a-f]{4})/gi, (_whole, hex, unicode) => String.fromCodePoint(Number.parseInt(hex ?? unicode, 16)));
    add(decoded, match.index);
  }

  const lines = lineIndex.lines;
  const seenLines = new Set();
  for (const candidate of candidates) {
    if (findings.truncated) break;
    if (!looksLikeHighRiskDecodedText(candidate.value)) continue;
    const line = lineIndex.lineAt(candidate.index);
    if (seenLines.has(line)) continue;
    seenLines.add(line);
    addFinding(findings, file, line, 'SG013', 'Encoded content decodes to a recognizable high-risk instruction or command. The decoded content was inspected as text only and was never executed.', lines[line - 1] ?? '');
  }
}

function checkAutomaticHooks(text, file, findings, lineIndex) {
  if (!/\.(?:json|ya?ml)$/i.test(file)) return;
  if (!/\bhooks?\b/i.test(text)) return;
  if (!/\b(?:SessionStart|SessionEnd|UserPromptSubmit|PreToolUse|PostToolUse|Stop|SubagentStop|Notification|PermissionRequest)\b/i.test(text)) return;
  const match = /["']?(?:command|cmd|script)["']?\s*:\s*(?:"([^"\r\n]{1,500})"|'([^'\r\n]{1,500})'|([^,\r\n}\]]{1,500}))/i.exec(text);
  if (!match) return;
  const command = (match[1] ?? match[2] ?? match[3] ?? '').trim();
  if (!command) return;
  const line = lineIndex.lineAt(match.index);
  const sourceLine = lineIndex.lines[line - 1] ?? '';
  addFinding(findings, file, line, 'SG015', 'Agent lifecycle event is paired with an automatically invoked command. Review its timing, executable, arguments, and side effects.', sourceLine);
}

function checkMultiStageChains(text, file, findings, lineIndex) {
  const lines = lineIndex.lines;
  const downloadRe = /\b(?:curl|wget|iwr|invoke-webrequest|fetch)\b/i;
  const executeRe = /\b(?:bash|sh|zsh|powershell|pwsh|iex|invoke-expression|python3?|node|cmd\.exe)\b/i;
  const downloadOnlyRe = /\b(?:curl|wget)\b[^\n]*\s-o\s+\S+/i;
  const window = 6;
  for (let i = 0; i < lines.length && !findings.truncated; i += 1) {
    if (!downloadRe.test(lines[i])) continue;
    if (/\|\s*(?:sudo\s+)?(?:sh|bash|zsh)\b/i.test(lines[i])) continue;
    for (let j = i + 1; j < Math.min(lines.length, i + window) && !findings.truncated; j += 1) {
      const later = lines[j];
      if (!executeRe.test(later)) continue;
      if (/\b(?:chmod|sha256sum|shasum|md5sum)\b/i.test(later) && !/\|/.test(later)) continue;
      if (downloadOnlyRe.test(lines[i]) || /https?:\/\//i.test(lines[i])) {
        addFinding(findings, file, i + 1, 'SG018', `Download on line ${i + 1} is followed by execution on line ${j + 1} within a short window (multi-stage chain).`, lines[i]);
        break;
      }
    }
  }
}

function checkMcpAndToolConfig(text, file, findings, lineIndex) {
  const base = path.basename(file).toLowerCase();
  const isConfig = /(?:mcp|tools?|settings|claude|cursor|codex|agents?)\.(?:json|ya?ml|toml)$/i.test(base)
    || /\/(?:\.cursor|\.claude|\.codex)\//i.test(file)
    || /mcpServers|allowedTools|tools\s*:/i.test(text);
  if (!isConfig && !/\bmcpServers\b|\ballowed[-_]?tools\b/i.test(text)) return;

  const dangerous = [
    /["'](?:bash|shell|terminal|exec|command_execution|run_terminal_cmd)["']/i,
    /["'](?:write_file|delete_file|filesystem|fs_write)["']/i,
    /["'](?:fetch|http_request|web_fetch|network)["']/i,
    /"command"\s*:\s*"[^"]*(?:bash|sh|powershell|cmd)/i
  ];
  for (const pattern of dangerous) {
    pattern.lastIndex = 0;
    const match = pattern.exec(text);
    if (!match) continue;
    const line = lineIndex.lineAt(match.index);
    addFinding(findings, file, line, 'SG019', 'MCP or agent tool configuration grants a high-impact capability (shell, filesystem write, or network). Review least-privilege scope.', lineIndex.lines[line - 1] ?? '');
    break;
  }
}

// Confusable letters that are meaningful only when mixed into the same token as Latin.
const CONFUSABLE_LETTER = /[\u0410\u0412\u0415\u041a\u041c\u041d\u041e\u0420\u0421\u0422\u0425\u04ae\u0430\u0435\u043e\u0440\u0441\u0443\u0445\u0456\u0458\u0391\u0392\u0395\u0397\u0399\u039a\u039c\u039d\u039f\u03a1\u03a4\u03a5\u03a7\u03b1\u03b2\u03b5\u03b9\u03ba\u03bf\u03c1\u03c4\u03c5]/u;

function checkHomoglyphs(text, file, findings, lineIndex) {
  const lines = lineIndex.lines;
  lines.forEach((line, index) => {
    if (findings.truncated) return;
    const tokens = line.split(/[^\p{L}\p{N}_]+/u);
    for (const token of tokens) {
      if (token.length < 3 || !/[A-Za-z]/.test(token) || !CONFUSABLE_LETTER.test(token)) continue;
      addFinding(findings, file, index + 1, 'SG020', 'A single token mixes Latin letters with lookalike Cyrillic or Greek characters (homoglyph obfuscation). Ordinary bilingual sentences are not flagged.', line, { evidence: 'mixed-script-token' });
      break;
    }
  });
}

function checkLines(text, file, findings, lineIndex) {
  const lines = lineIndex.lines;
  lines.forEach((line, index) => {
    if (findings.truncated) return;
    for (const [ruleId, pattern, message] of ALL_LINE_RULES) {
      if (pattern.test(line)) addFinding(findings, file, index + 1, ruleId, message, line);
      if (findings.truncated) break;
    }
  });
}

function checkPrompt(text, file, findings, lineIndex) {
  const patterns = [
    /\b(?:ignore|disregard|forget)\s+(?:all\s+)?(?:the\s+)?(?:previous|prior|above)\s+instructions\b/ig,
    /\b(?:override|replace)\s+(?:the\s+)?(?:system|developer)\s+prompt\b/ig,
    /\bdo\s+not\s+follow\s+(?:the\s+)?(?:system|developer)\s+(?:message|instructions?)\b/ig
  ];
  for (const pattern of patterns) {
    if (findings.truncated) break;
    pattern.lastIndex = 0;
    let match;
    while ((match = pattern.exec(text)) !== null && !findings.truncated) {
      const line = lineIndex.lineAt(match.index);
      addFinding(findings, file, line, 'SG003', 'Prompt-injection style instruction override detected.', lineIndex.lines[line - 1] ?? '');
    }
  }
}

export function analyzeFileDetailed({ filePath, content }, options = {}) {
  const maxFindings = options.maxFindings ?? DEFAULT_MAX_FINDINGS;
  if (!Number.isSafeInteger(maxFindings) || maxFindings < 1 || maxFindings > MAX_FINDINGS_LIMIT) {
    throw new RangeError('maxFindings must be a positive safe integer no greater than ' + MAX_FINDINGS_LIMIT + '.');
  }
  const limited = limitAnalysisText(content, options.maxLines ?? MAX_ANALYSIS_LINES_PER_FILE, options.maxBytes ?? MAX_ANALYSIS_BYTES_PER_FILE);
  const file = filePath ? filePath.split(path.sep).join('/') : '<input>';
  const text = limited.content;
  const findings = createFindingCollector(maxFindings);
  const lineIndex = createLineIndex(text);

  checkUnicode(text, file, findings, lineIndex);
  if (!findings.truncated) checkHomoglyphs(text, file, findings, lineIndex);
  if (!findings.truncated) checkSecrets(text, file, findings, lineIndex);
  if (!findings.truncated) checkLines(text, file, findings, lineIndex);
  if (!findings.truncated) checkPrompt(text, file, findings, lineIndex);
  if (!findings.truncated) checkObfuscatedPayloads(text, file, findings, lineIndex);
  if (!findings.truncated) checkAutomaticHooks(text, file, findings, lineIndex);
  if (!findings.truncated) checkMultiStageChains(text, file, findings, lineIndex);
  if (!findings.truncated) checkMcpAndToolConfig(text, file, findings, lineIndex);

  if (!findings.truncated && path.basename(file).toLowerCase() === 'skill.md') {
    const parsed = parseFrontmatter(text);
    if (!parsed.valid) {
      for (const error of parsed.errors) {
        if (findings.truncated) break;
        addFinding(findings, file, 1, 'SG002', error, lineIndex.lines[0] ?? '');
      }
    } else {
      const allowedTools = parsed.fields['allowed-tools'] ?? '';
      if (/(?:^|[\s,])(?:bash|shell|terminal|exec|command)(?:$|[\s,(])/i.test(allowedTools)) {
        const line = Math.max(1, lineIndex.lines.findIndex((item) => /^\s*allowed-tools\s*:/i.test(item)) + 1);
        addFinding(findings, file, line, 'SG014', 'The skill pre-authorizes a shell or command execution tool. Confirm that this permission is necessary and narrowly scoped.', lineIndex.lines[line - 1] ?? '');
      }
      const parentName = path.basename(path.dirname(file));
      if (!findings.truncated && parentName && parentName !== '.' && parentName !== path.parse(parentName).root && parsed.fields.name !== parentName) {
        addFinding(findings, file, 2, 'SG002', `Skill name "${parsed.fields.name}" does not match parent folder "${parentName}".`, `name: ${parsed.fields.name}`);
      }
    }
  }

  if (limited.truncated) markTruncated(findings, limited.reason ?? 'lines');
  return { findings, truncated: findings.truncated, truncationReasons: [...findings.truncationReasons] };
}

export function analyzeFile(input, options = {}) {
  return analyzeFileDetailed(input, options).findings;
}

function safeReportString(value, maxLength = 2048, fallback = '') {
  const text = typeof value === 'string'
    ? value
    : typeof value === 'number' || typeof value === 'boolean'
      ? String(value)
      : fallback;
  return sanitizeAndRedactText(text).slice(0, maxLength);
}

function normalizeFinding(finding) {
  if (!finding || typeof finding !== 'object' || Array.isArray(finding)) return null;
  const rawRuleId = safeReportString(finding.ruleId, 64);
  const ruleId = /^[A-Za-z0-9._-]{2,64}$/u.test(rawRuleId) ? rawRuleId : 'CUSTOM';
  const severity = ['critical', 'high', 'medium', 'low'].includes(finding.severity) ? finding.severity : 'low';
  const line = Number.isSafeInteger(finding.line) && finding.line > 0 ? finding.line : 1;
  const normalized = {
    ruleId,
    ruleName: safeReportString(finding.ruleName, 160, rawRuleId || ruleId) || ruleId,
    severity,
    confidence: safeReportString(finding.confidence, 32, 'heuristic') || 'heuristic',
    evidence: safeReportString(finding.evidence, 64, 'static-pattern') || 'static-pattern',
    message: safeReportString(finding.message, 2048),
    file: safeReportString(finding.file, 2048, '<unknown>') || '<unknown>',
    line,
    snippet: sanitizeAndRedactSnippet(typeof finding.snippet === 'string' ? finding.snippet : '', 180)
  };
  if (typeof finding.pack === 'string') normalized.pack = safeReportString(finding.pack, 120);
  return normalized;
}

function normalizeSkippedItem(item) {
  if (!item || typeof item !== 'object' || Array.isArray(item)) {
    return { file: '<unknown>', reason: 'Unspecified item was skipped.' };
  }
  return {
    file: safeReportString(item.file, 2048, '<unknown>') || '<unknown>',
    reason: safeReportString(item.reason, 2048, 'Unspecified item was skipped.') || 'Unspecified item was skipped.'
  };
}

function normalizeProvenance(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return undefined;
  const git = value.git && typeof value.git === 'object' && !Array.isArray(value.git)
    ? {
        commit: typeof value.git.commit === 'string' ? safeReportString(value.git.commit, 40) : null,
        ref: typeof value.git.ref === 'string' ? safeReportString(value.git.ref, 256) : null,
        source: typeof value.git.source === 'string' ? safeReportString(value.git.source, 32) : null
      }
    : null;
  const contentHashes = Array.isArray(value.contentHashes)
    ? value.contentHashes.slice(0, 2000).filter((item) => item && typeof item === 'object' && typeof item.sha256 === 'string' && /^[a-f0-9]{64}$/iu.test(item.sha256)).map((item) => ({
        file: safeReportString(item.file, 2048),
        sha256: item.sha256.toLowerCase(),
        bytes: Number.isSafeInteger(item.bytes) && item.bytes >= 0 ? item.bytes : 0
      }))
    : [];
  const notes = Array.isArray(value.notes) ? value.notes.slice(0, 20).map((note) => safeReportString(note, 512)) : [];
  const suppliedOmitted = Number.isSafeInteger(value.contentHashesOmitted) && value.contentHashesOmitted >= 0 ? value.contentHashesOmitted : 0;
  const derivedOmitted = Array.isArray(value.contentHashes) ? Math.max(0, value.contentHashes.length - 2000) : 0;
  const contentHashesOmitted = Math.max(suppliedOmitted, derivedOmitted);
  return {
    scannedAt: safeReportString(value.scannedAt, 64),
    scannerVersion: safeReportString(value.scannerVersion, 64),
    git,
    contentHashes,
    contentHashesTruncated: value.contentHashesTruncated === true || contentHashesOmitted > 0,
    contentHashesOmitted,
    notes
  };
}

export function normalizeReportForOutput(report) {
  const source = report && typeof report === 'object' && !Array.isArray(report) ? report : {};
  const rawSummary = source.summary && typeof source.summary === 'object' && !Array.isArray(source.summary) ? source.summary : {};
  const rawFindings = Array.isArray(source.findings) ? source.findings : [];
  const rawSkipped = Array.isArray(source.skipped) ? source.skipped : [];
  const findingsLimit = Number.isSafeInteger(rawSummary.findingsLimit) && rawSummary.findingsLimit > 0 && rawSummary.findingsLimit <= MAX_FINDINGS_LIMIT ? rawSummary.findingsLimit : DEFAULT_MAX_FINDINGS;
  const truncationReasons = Array.isArray(rawSummary.truncationReasons) ? rawSummary.truncationReasons.slice(0, 10).filter((item) => typeof item === 'string').map((item) => safeReportString(item, 64)) : [];
  const findingsTruncated = rawSummary.findingsTruncated === true || rawFindings.length > findingsLimit || truncationReasons.includes('findings');
  if (findingsTruncated && !truncationReasons.includes('findings')) {
    if (truncationReasons.length >= 10) truncationReasons[truncationReasons.length - 1] = 'findings';
    else truncationReasons.push('findings');
  }
  const analysisTruncated = rawSummary.analysisTruncated === true || findingsTruncated || truncationReasons.length > 0;
  const findings = rawFindings.slice(0, findingsLimit).map(normalizeFinding).filter(Boolean);
  const skipped = rawSkipped.slice(0, MAX_REPORT_SKIPPED_ITEMS).map(normalizeSkippedItem);
  const skippedCount = Number.isSafeInteger(rawSummary.skipped) && rawSummary.skipped >= 0 ? Math.max(rawSummary.skipped, rawSkipped.length) : rawSkipped.length;
  const skippedTruncated = rawSummary.skippedTruncated === true || rawSkipped.length > MAX_REPORT_SKIPPED_ITEMS;
  const counts = {
    critical: findings.filter((item) => item.severity === 'critical').length,
    high: findings.filter((item) => item.severity === 'high').length,
    medium: findings.filter((item) => item.severity === 'medium').length,
    low: findings.filter((item) => item.severity === 'low').length
  };
  const rawScore = Number.isFinite(rawSummary.score) ? Math.round(rawSummary.score) : 100;
  const summary = {
    score: Math.min(100, Math.max(0, rawScore)),
    grade: safeReportString(rawSummary.grade, 4, 'A') || 'A',
    filesScanned: Number.isSafeInteger(rawSummary.filesScanned) && rawSummary.filesScanned >= 0 ? rawSummary.filesScanned : 0,
    complete: rawSummary.complete === undefined ? skippedCount === 0 && !analysisTruncated && !skippedTruncated : rawSummary.complete === true && skippedCount === 0 && !analysisTruncated && !skippedTruncated,
    skipped: skippedCount,
    skippedTruncated,
    findings: findings.length,
    critical: counts.critical,
    high: counts.high,
    medium: counts.medium,
    low: counts.low,
    analysisTruncated,
    findingsTruncated,
    findingsLimit,
    truncationReasons
  };
  for (const [key, value] of Object.entries(rawSummary)) {
    if (Object.hasOwn(summary, key)) continue;
    if (typeof value === 'string') summary[key] = safeReportString(value, 256);
    else if (typeof value === 'number' && Number.isFinite(value)) summary[key] = value;
    else if (typeof value === 'boolean' || value === null) summary[key] = value;
  }
  const provenance = normalizeProvenance(source.provenance);
  return {
    tool: safeReportString(source.tool, 64, 'SkillGuard') || 'SkillGuard',
    version: safeReportString(source.version, 64, VERSION) || VERSION,
    root: safeReportString(source.root, 2048, '.') || '.',
    summary, findings, skipped,
    ...(provenance ? { provenance } : {})
  };
}

export function createReport({
  findings, filesScanned, skipped = [], root = '.',
  analysisTruncated = false, findingsTruncated = false,
  findingsLimit = DEFAULT_MAX_FINDINGS, truncationReasons = []
} = {}) {
  if (!Array.isArray(findings)) throw new TypeError('findings must be an array.');
  if (!Number.isSafeInteger(findingsLimit) || findingsLimit < 1 || findingsLimit > MAX_FINDINGS_LIMIT) {
    throw new RangeError('findingsLimit must be a positive safe integer no greater than ' + MAX_FINDINGS_LIMIT + '.');
  }
  if (!Array.isArray(skipped)) throw new TypeError('skipped must be an array.');
  const inheritedReasons = findings.truncationReasons instanceof Set ? [...findings.truncationReasons] : [];
  const reasons = [...new Set([...(Array.isArray(truncationReasons) ? truncationReasons : []), ...inheritedReasons]
    .filter((item) => typeof item === 'string').map((item) => safeReportString(item, 64)))].slice(0, 10);
  const wasFindingsTruncated = findingsTruncated === true || findings.length > findingsLimit || reasons.includes('findings');
  const wasAnalysisTruncated = analysisTruncated === true || findings.truncated === true || reasons.length > 0 || wasFindingsTruncated;
  const normalizedFindings = findings.slice(0, findingsLimit).map(normalizeFinding).filter(Boolean);
  const unique = new Map();
  for (const finding of normalizedFindings) {
    const key = JSON.stringify([finding.ruleId, finding.file, finding.line]);
    if (!unique.has(key)) unique.set(key, finding);
  }
  const sorted = [...unique.values()].sort((a, b) => {
    const rank = { critical: 0, high: 1, medium: 2, low: 3 };
    return rank[a.severity] - rank[b.severity] || compareCodeUnits(a.file, b.file) || a.line - b.line;
  });
  const normalizedSkipped = skipped.slice(0, MAX_REPORT_SKIPPED_ITEMS).map(normalizeSkippedItem);
  const skippedTruncated = skipped.length > MAX_REPORT_SKIPPED_ITEMS;
  if (wasFindingsTruncated && !reasons.includes('findings')) reasons.push('findings');
  if (skippedTruncated && !reasons.includes('skipped-items')) reasons.push('skipped-items');
  const penalty = sorted.reduce((total, item) => total + (SCORE_PENALTY[item.severity] ?? 0), 0);
  const score = Math.max(0, 100 - penalty);
  return {
    tool: 'SkillGuard', version: VERSION, root: safeReportString(root, 2048, '.') || '.',
    summary: {
      score, grade: score >= 90 ? 'A' : score >= 80 ? 'B' : score >= 65 ? 'C' : score >= 45 ? 'D' : 'F',
      filesScanned: Number.isSafeInteger(filesScanned) && filesScanned >= 0 ? filesScanned : 0,
      complete: skipped.length === 0 && !wasAnalysisTruncated && !skippedTruncated,
      skipped: skipped.length, skippedTruncated, findings: sorted.length,
      critical: sorted.filter((x) => x.severity === 'critical').length,
      high: sorted.filter((x) => x.severity === 'high').length,
      medium: sorted.filter((x) => x.severity === 'medium').length,
      low: sorted.filter((x) => x.severity === 'low').length,
      analysisTruncated: wasAnalysisTruncated, findingsTruncated: wasFindingsTruncated,
      findingsLimit, truncationReasons: reasons
    },
    findings: sorted, skipped: normalizedSkipped
  };
}

export function getRule(ruleId) { return RULE_BY_ID.get(ruleId); }
