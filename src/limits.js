export const MAX_FILE_BYTES = 1024 * 1024;
export const MAX_ANALYSIS_LINES_PER_FILE = 100_000;

export function limitUtf8Text(value, maxBytes = MAX_FILE_BYTES) {
  if (!Number.isSafeInteger(maxBytes) || maxBytes < 1 || maxBytes > MAX_FILE_BYTES) {
    throw new RangeError('maxBytes must be a positive safe integer no greater than ' + MAX_FILE_BYTES + '.');
  }
  const text = String(value ?? '');
  let bytes = 0;
  let offset = 0;
  while (offset < text.length) {
    const codePoint = text.codePointAt(offset);
    const characterLength = codePoint > 0xffff ? 2 : 1;
    const characterBytes = codePoint <= 0x7f ? 1 : codePoint <= 0x7ff ? 2 : codePoint <= 0xffff ? 3 : 4;
    if (bytes + characterBytes > maxBytes) {
      return { content: text.slice(0, offset), truncated: true };
    }
    bytes += characterBytes;
    offset += characterLength;
  }
  return { content: text, truncated: false };
}
