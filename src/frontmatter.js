import { MAX_FILE_BYTES, MAX_ANALYSIS_LINES_PER_FILE, limitUtf8Text } from './limits.js';

export const MAX_FRONTMATTER_BYTES = MAX_FILE_BYTES;
export const MAX_FRONTMATTER_LINES = MAX_ANALYSIS_LINES_PER_FILE;

/** Lightweight frontmatter reader for the Agent Skills format.
 * It intentionally validates the fields SkillGuard relies on without pretending
 * to be a complete YAML parser.
 */

function stripYamlComment(value) {
  const text = value.trimEnd();
  const first = text.trimStart()[0];
  if (first === '#') return '';
  if (first !== '"' && first !== "'") {
    return text.replace(/\s+#.*$/u, '').trimEnd();
  }

  const start = text.indexOf(first);
  let escaped = false;
  for (let index = start + 1; index < text.length; index += 1) {
    const character = text[index];
    if (first === '"') {
      if (escaped) {
        escaped = false;
        continue;
      }
      if (character === '\\') {
        escaped = true;
        continue;
      }
      if (character === '"') {
        return /^\s+#/u.test(text.slice(index + 1)) ? text.slice(0, index + 1).trimEnd() : text;
      }
    } else {
      if (character === "'" && text[index + 1] === "'") {
        index += 1;
        continue;
      }
      if (character === "'") {
        return /^\s+#/u.test(text.slice(index + 1)) ? text.slice(0, index + 1).trimEnd() : text;
      }
    }
  }
  return text;
}

function unquote(value) {
  const text = stripYamlComment(value).trim();
  if (text.length >= 2 && ((text.startsWith('"') && text.endsWith('"')) || (text.startsWith("'") && text.endsWith("'")))) {
    return text.slice(1, -1).replace(/\\([\\"'])/g, '$1').replace(/''/g, "'");
  }
  return text;
}

function parseBlockScalarHeader(value) {
  const match = value.match(/^([|>])([+-]?[1-9]?|[1-9][+-]?)?(?:\s+#.*)?$/u);
  if (!match) return null;
  const indentation = match[2]?.match(/[1-9]/u)?.[0];
  return { indentation: indentation ? Number(indentation) : null };
}

export function parseFrontmatter(content) {
  const limited = limitUtf8Text(content, MAX_FRONTMATTER_BYTES);
  const text = limited.content.replace(/^\uFEFF/, '');
  const lineEnd = text.indexOf('\n');
  const firstLine = (lineEnd < 0 ? text : text.slice(0, lineEnd)).replace(/\r$/u, '').trim();
  if (limited.truncated) {
    return {
      found: firstLine === '---',
      valid: false,
      fields: {},
      body: '',
      errors: ['Frontmatter input exceeds ' + MAX_FRONTMATTER_BYTES + ' UTF-8 byte limit; parsing stopped.'],
      truncated: true
    };
  }
  let lineCount = 1;
  for (let index = 0; index < text.length; index += 1) {
    if (text.charCodeAt(index) === 10 && ++lineCount > MAX_FRONTMATTER_LINES) {
      return {
        found: firstLine === '---',
        valid: false,
        fields: {},
        body: '',
        errors: ['Frontmatter input exceeds ' + MAX_FRONTMATTER_LINES + ' line limit; parsing stopped.'],
        truncated: true
      };
    }
  }
  const lines = text.split(/\r?\n/);
  if (lines[0]?.trim() !== '---') {
    return { found: false, valid: false, fields: {}, body: text, errors: ['Frontmatter must start with --- on the first line.'] };
  }

  const closing = lines.findIndex((line, index) => index > 0 && line === '---');
  if (closing < 0) {
    return { found: true, valid: false, fields: {}, body: '', errors: ['Frontmatter is missing its closing --- delimiter.'] };
  }

  const fields = {};
  const errors = [];
  let currentKey = null;
  let blockIndent = null;

  for (let index = 1; index < closing; index += 1) {
    const line = lines[index];

    if (blockIndent !== null) {
      const indent = line.match(/^\s*/)?.[0].length ?? 0;
      if (!line.trim()) {
        // Blank lines are content inside YAML block scalars, not ignorable YAML spacing.
        fields[currentKey] = `${fields[currentKey] ?? ''}\n`;
        continue;
      }
      if (indent >= blockIndent) {
        fields[currentKey] = `${fields[currentKey] ?? ''}${fields[currentKey] ? '\n' : ''}${line.trim()}`;
        continue;
      }
      blockIndent = null;
      currentKey = null;
    }

    if (!line.trim() || /^\s*#/.test(line)) continue;
    // Agent Skills permits a nested metadata mapping; this lightweight parser
    // validates the fields SkillGuard needs and leaves metadata values alone.
    if (/^\s+/.test(line) && Object.hasOwn(fields, 'metadata')) continue;

    const match = line.match(/^([A-Za-z][A-Za-z0-9_-]*)\s*:\s*(.*)$/);
    if (!match) {
      errors.push(`Invalid frontmatter line ${index + 1}.`);
      continue;
    }
    const key = match[1];
    const value = match[2].trim();
    if (Object.hasOwn(fields, key)) errors.push(`Duplicate frontmatter field: ${key}.`);
    const blockHeader = parseBlockScalarHeader(value);
    if (blockHeader) {
      fields[key] = '';
      currentKey = key;
      const keyIndent = line.match(/^ */)?.[0].length ?? 0;
      blockIndent = keyIndent + (blockHeader.indentation ?? 2);
    } else if (value === '' && key === 'metadata') {
      fields[key] = '';
    } else {
      fields[key] = unquote(value);
    }
  }

  const name = fields.name;
  const description = fields.description;
  if (!name) errors.push('Required field "name" is missing or empty.');
  else {
    if (name.length > 64) errors.push('Field "name" must be 64 characters or fewer.');
    if (!/^[a-z0-9]+(?:-[a-z0-9]+)*$/u.test(name)) errors.push('Field "name" must use lowercase letters, numbers, and single hyphens only.');
  }
  if (!description) errors.push('Required field "description" is missing or empty.');
  else if (description.length > 1024) errors.push('Field "description" must be 1024 characters or fewer.');
  if (fields.compatibility && fields.compatibility.length > 500) errors.push('Field "compatibility" must be 500 characters or fewer.');

  return {
    found: true,
    valid: errors.length === 0,
    fields,
    body: lines.slice(closing + 1).join('\n'),
    errors,
    frontmatterLineCount: closing + 1
  };
}
