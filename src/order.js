/**
 * Compare strings by UTF-16 code units, independent of the host locale.
 * Used for canonical filesystem, report, and integrity-manifest ordering.
 */
export function compareCodeUnits(left, right) {
  if (left < right) return -1;
  if (left > right) return 1;
  return 0;
}
