export const SECRET_PATTERNS = [
  { regex: /-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----/g, label: 'private key block' },
  { regex: /\bAKIA[0-9A-Z]{16}\b/g, label: 'AWS access key ID' },
  { regex: /\bASIA[0-9A-Z]{16}\b/g, label: 'AWS temporary access key ID' },
  { regex: /\bgh[pousr]_[A-Za-z0-9_]{20,}\b/g, label: 'GitHub token' },
  { regex: /\bgithub_pat_[A-Za-z0-9_]{20,}\b/g, label: 'GitHub fine-grained token' },
  // Prefer the specific Anthropic pattern when it covers the same token.
  { regex: /\bsk-(?!ant-api\d{2}-[A-Za-z0-9_-]{20,}\b)(?:proj-)?[A-Za-z0-9_-]{24,}\b/g, label: 'API-key-like token', redactionRegex: /\bsk-(?:proj-)?[A-Za-z0-9_-]{24,}\b/g },
  { regex: /\bsk-ant-api\d{2}-[A-Za-z0-9_-]{20,}\b/g, label: 'Anthropic API key' },
  { regex: /\b(?:xox[baprs]-)[A-Za-z0-9-]{10,}\b/g, label: 'Slack token' },
  { regex: /\bAIza[0-9A-Za-z_-]{35}\b/g, label: 'Google API key' },
  { regex: /\bglpat-[A-Za-z0-9_-]{20,}\b/g, label: 'GitLab personal access token' },
  { regex: /\bnpm_[A-Za-z0-9]{36}\b/g, label: 'npm access token' },
  { regex: /\bhf_[A-Za-z0-9]{30,}\b/g, label: 'Hugging Face token' },
  { regex: /\bpypi-[A-Za-z0-9_-]{50,}\b/g, label: 'PyPI token' },
  { regex: /\bdckr_pat_[A-Za-z0-9_-]{20,}\b/g, label: 'Docker Hub personal access token' },
  { regex: /\bsk_live_[A-Za-z0-9]{24,}\b/g, label: 'Stripe live secret key' },
  { regex: /\b\d{8,10}:[A-Za-z0-9_-]{35}\b/g, label: 'Telegram bot token' },
  { regex: /\b(?:aws_secret_access_key|secret_access_key)\s*[:=]\s*['"]?[A-Za-z0-9/+=]{40}(?![A-Za-z0-9/+=])/gi, label: 'AWS secret access key assignment' },
  { regex: /\bxai-[A-Za-z0-9_-]{20,}\b/g, label: 'xAI API key' },
  { regex: /\bBearer\s+[A-Za-z0-9._\-]{30,}\b/g, label: 'Bearer token' },
  { regex: /\beya[A-Za-z0-9_-]{10,}\.[A-Za-z0-9._-]{10,}\.[A-Za-z0-9._-]{10,}\b/g, label: 'JWT-like token' },
  { regex: /\bAZURE_[A-Z0-9_]*(?:KEY|SECRET|TOKEN|PASSWORD)\s*[:=]\s*['"][^'"\n]{8,}/gi, label: 'Azure secret assignment' },
  { regex: /\b(?:OPENAI_API_KEY|ANTHROPIC_API_KEY|GROQ_API_KEY)\s*[:=]\s*['"]?[A-Za-z0-9_-]{16,}/gi, label: 'LLM provider key assignment' }
];

export const UNSAFE_UNICODE_PATTERN = /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F-\u009F\u00AD\u034F\u061C\u200B-\u200F\u2028-\u202E\u2060-\u206F\uFEFF]/u;
const SANITIZE_UNICODE_GLOBAL_PATTERN = /[\u0000-\u001F\u007F-\u009F\u00AD\u034F\u061C\u200B-\u200F\u2028-\u202E\u2060-\u206F\uFEFF]/gu;

function sanitizeSnippet(value) {
  return String(value).replace(SANITIZE_UNICODE_GLOBAL_PATTERN, (character) => {
    const code = character.codePointAt(0).toString(16).toUpperCase().padStart(4, '0');
    return '[U+' + code + ']';
  });
}

function redactSecretValues(value) {
  let safeLine = value;
  // Detection deduplication must not narrow the original redaction coverage.
  for (const { regex, redactionRegex = regex } of SECRET_PATTERNS) {
    const flags = redactionRegex.flags.includes('g') ? redactionRegex.flags : redactionRegex.flags + 'g';
    const redactor = new RegExp(redactionRegex.source, flags);
    safeLine = safeLine.replace(redactor, '[REDACTED]');
  }
  return safeLine;
}

export function sanitizeAndRedactText(value) {
  return sanitizeSnippet(redactSecretValues(String(value)));
}

export function sanitizeAndRedactSnippet(value, maxLength = 180) {
  const limit = Number.isSafeInteger(maxLength) && maxLength >= 0 ? maxLength : 180;
  return sanitizeAndRedactText(value).trim().slice(0, limit);
}
